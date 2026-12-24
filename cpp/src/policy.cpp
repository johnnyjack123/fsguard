// Policy documents (spec section 10.7).
// SPDX-License-Identifier: MIT OR Apache-2.0
#include "guard_impl.hpp"

#include <stdexcept>

namespace fsguard::detail {

namespace {

constexpr std::int64_t kMaxInt = (std::int64_t(1) << 53) - 1;

[[noreturn]] void bad(const std::string& why) { throw std::invalid_argument(why); }

bool has_key(std::initializer_list<const char*> keys, const std::string& k) {
    for (const char* key : keys) {
        if (k == key) {
            return true;
        }
    }
    return false;
}

std::vector<std::string> string_list(const json::Value* v, const char* key) {
    std::vector<std::string> out;
    if (v == nullptr) {
        return out;
    }
    if (!v->is_array()) {
        bad(std::string("'") + key + "' must be a list of strings");
    }
    for (const auto& x : v->array) {
        if (!x.is_string()) {
            bad(std::string("'") + key + "' entries must be strings");
        }
        out.push_back(x.string);
    }
    return out;
}

std::optional<std::uint64_t> opt_u64(const json::Value* v, const char* key) {
    if (v == nullptr) {
        return std::nullopt;
    }
    if (!v->is_number() || !v->is_integer || v->integer < 0 || v->integer > kMaxInt) {
        bad(std::string("'") + key + "' must be an integer from 0 to 2^53 - 1");
    }
    return static_cast<std::uint64_t>(v->integer);
}

std::optional<bool> opt_bool(const json::Value* v, const char* key) {
    if (v == nullptr) {
        return std::nullopt;
    }
    if (!v->is_bool()) {
        bad(std::string("'") + key + "' must be true or false");
    }
    return v->boolean;
}

bool valid_name(const std::string& n) {
    if (n.empty()) {
        return false;
    }
    auto alpha = [](char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); };
    auto digit = [](char c) { return c >= '0' && c <= '9'; };
    if (!alpha(n[0]) && n[0] != '_') {
        return false;
    }
    for (char c : n) {
        if (!alpha(c) && !digit(c) && c != '_') {
            return false;
        }
    }
    return true;
}

// A variable's value is inserted literally; it must not be empty, contain NUL or a `..`
// component (an empty ${BASE} would turn ${BASE}/data into /data).
void check_value(const std::string& name, const std::string& v) {
    if (v.empty()) {
        bad("variable '" + name + "' is empty");
    }
    if (v.find('\0') != std::string::npos) {
        bad("variable '" + name + "' contains NUL");
    }
    std::string cur;
    auto dotdot = false;
    for (std::size_t i = 0; i <= v.size(); ++i) {
        bool sep = i == v.size() || v[i] == '/';
#ifdef _WIN32
        sep = sep || v[i] == '\\';
#endif
        if (sep) {
            dotdot = dotdot || cur == "..";
            cur.clear();
        } else {
            cur.push_back(v[i]);
        }
    }
    if (dotdot) {
        bad("variable '" + name + "' contains a '..' component");
    }
}

std::optional<std::string> home() {
#ifdef _WIN32
    return plat::get_env("USERPROFILE");
#else
    return plat::get_env("HOME");
#endif
}

std::optional<std::string> builtin(const std::string& name) {
    if (name == "HOME") {
        return home();
    }
    if (name == "TEMP") {
        return to_utf8(plat::temp_dir());
    }
    if (name == "CWD") {
        return to_utf8(plat::current_dir());
    }
#ifdef _WIN32
    if (name == "APPDATA" || name == "LOCALAPPDATA" || name == "PROGRAMDATA") {
        return plat::get_env(name);
    }
#else
    struct Xdg {
        const char* name;
        const char* sub;
    };
    static const Xdg xdg[] = {
        {"XDG_CONFIG_HOME", ".config"},
        {"XDG_DATA_HOME", ".local/share"},
        {"XDG_CACHE_HOME", ".cache"},
        {"XDG_STATE_HOME", ".local/state"},
    };
    for (const auto& x : xdg) {
        if (name == x.name) {
            auto v = plat::get_env(name);
            // The XDG specification ignores relative values.
            if (v && !v->empty() && (*v)[0] == '/') {
                return v;
            }
            auto h = home();
            if (!h || h->empty()) {
                return std::nullopt;
            }
            return *h + "/" + x.sub;
        }
    }
#endif
    return std::nullopt;
}

// Expands ${NAME} and ${env:NAME} (10.7); values are not expanded again.
std::string expand(const std::string& s, const std::map<std::string, std::string>& vars) {
    std::string out;
    std::size_t pos = 0;
    for (;;) {
        std::size_t i = s.find("${", pos);
        if (i == std::string::npos) {
            out += s.substr(pos);
            return out;
        }
        out += s.substr(pos, i - pos);
        std::size_t end = s.find('}', i + 2);
        if (end == std::string::npos) {
            bad("unterminated variable in '" + s + "'");
        }
        std::string name = s.substr(i + 2, end - i - 2);
        bool env = name.rfind("env:", 0) == 0;
        std::string bare = env ? name.substr(4) : name;
        if (!valid_name(bare)) {
            bad("invalid variable name '" + name + "' in '" + s + "'");
        }
        std::string value;
        if (env) {
            auto v = plat::get_env(bare);
            if (!v) {
                bad("environment variable '" + bare + "' is not set");
            }
            value = *v;
        } else if (auto it = vars.find(bare); it != vars.end()) {
            value = it->second;
        } else if (auto b = builtin(bare)) {
            value = *b;
        } else {
            bad("unknown or unset variable '" + bare + "'");
        }
        check_value(name, value);
        out += value;
        pos = end + 1;
    }
}

std::filesystem::path resolve_path(const std::string& s, const std::optional<std::filesystem::path>& base) {
    if (s.empty()) {
        bad("the path is empty after expansion");
    }
    std::filesystem::path p = u8path(s);
    if (p.is_absolute() || looks_absolute(s)) {
        return p;
    }
    if (base) {
        return *base / p;
    }
    // The process's current directory must never become a root by accident.
    bad("relative path '" + s + "' needs a policy file to be resolved against");
}

} // namespace

void check_marker_id(std::string_view m) {
    bool ok = !m.empty() && m.size() <= 64;
    for (char c : m) {
        bool allowed = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' ||
                       c == '_' || c == '-';
        ok = ok && allowed;
    }
    if (!ok) {
        bad("invalid marker_id \"" + std::string(m) + "\": 1 to 64 characters from A-Z a-z 0-9 . _ -");
    }
}

RootSpec parse_root(const json::Value& r, const std::map<std::string, std::string>& vars,
                    const std::optional<std::filesystem::path>& base) {
    if (!r.is_object()) {
        bad("a root must be an object");
    }
    for (const auto& m : r.object) {
        if (!has_key({"path", "name", "perms", "deny", "quota_bytes", "create", "backup", "allow_filesystem_root"},
                     m.first)) {
            bad("unknown key '" + m.first + "'");
        }
    }
    const json::Value* path = r.find("path");
    if (path == nullptr) {
        bad("'path' is required");
    }
    if (!path->is_string() || path->string.empty()) {
        bad("'path' must be a non-empty string");
    }
    RootSpec spec;
    spec.path = resolve_path(expand(path->string, vars), base);
    spec.perms = Perms::read_only();
    if (const json::Value* p = r.find("perms")) {
        if (p->is_string()) {
            if (p->string == "read-only") {
                spec.perms = Perms::read_only();
            } else if (p->string == "read-write") {
                spec.perms = Perms::read_write();
            } else {
                bad("unknown permission preset '" + p->string + "'");
            }
        } else if (p->is_array()) {
            Perms out = Perms::none();
            for (const auto& it : p->array) {
                if (!it.is_string()) {
                    bad("permission names must be strings");
                }
                auto one = Perms::from_name(it.string);
                if (!one) {
                    bad("unknown permission '" + it.string + "'");
                }
                if (out.contains(*one)) {
                    bad("permission '" + it.string + "' listed twice");
                }
                out |= *one;
            }
            spec.perms = out;
        } else {
            bad("'perms' must be a preset name or a list");
        }
    }
    spec.opts.deny = string_list(r.find("deny"), "deny");
    spec.opts.create = opt_bool(r.find("create"), "create").value_or(false);
    spec.opts.backup = opt_bool(r.find("backup"), "backup").value_or(false);
    spec.opts.allow_filesystem_root = opt_bool(r.find("allow_filesystem_root"), "allow_filesystem_root").value_or(false);
    if (const json::Value* n = r.find("name")) {
        if (!n->is_string() || n->string.empty()) {
            bad("'name' must be a non-empty string");
        }
        spec.opts.name = n->string;
    }
    spec.opts.quota_bytes = opt_u64(r.find("quota_bytes"), "quota_bytes");
    return spec;
}

PolicySpec parse_policy(const json::Value& doc, const std::map<std::string, std::string>& vars,
                        const std::optional<std::filesystem::path>& base) {
    if (!doc.is_object()) {
        bad("the policy must be a JSON object");
    }
    for (const auto& m : doc.object) {
        if (!has_key({"$schema", "version", "roots", "deny", "max_delete_files", "max_delete_bytes", "require_marker",
                      "dry_run", "trash_dir", "temp", "marker_id"},
                     m.first)) {
            bad("unknown key '" + m.first + "'");
        }
    }
    if (const json::Value* s = doc.find("$schema"); s != nullptr && !s->is_string()) {
        bad("'$schema' must be a string");
    }
    const json::Value* ver = doc.find("version");
    if (ver == nullptr) {
        bad("'version' is required");
    }
    if (!ver->is_number() || !ver->is_integer || ver->integer != 1) {
        bad("'version' must be 1");
    }
    const json::Value* roots = doc.find("roots");
    if (roots == nullptr) {
        bad("'roots' is required");
    }
    if (!roots->is_array()) {
        bad("'roots' must be an array");
    }
    PolicySpec spec;
    spec.deny = string_list(doc.find("deny"), "deny");
    spec.max_delete_files = opt_u64(doc.find("max_delete_files"), "max_delete_files");
    spec.max_delete_bytes = opt_u64(doc.find("max_delete_bytes"), "max_delete_bytes");
    spec.require_marker = opt_bool(doc.find("require_marker"), "require_marker");
    spec.dry_run = opt_bool(doc.find("dry_run"), "dry_run");
    spec.temp = opt_bool(doc.find("temp"), "temp").value_or(false);
    if (const json::Value* t = doc.find("trash_dir")) {
        if (!t->is_string() || t->string.empty()) {
            bad("'trash_dir' must be a non-empty string");
        }
        try {
            spec.trash_dir = resolve_path(expand(t->string, vars), base);
        } catch (const std::invalid_argument& e) {
            bad(std::string("trash_dir: ") + e.what());
        }
    }
    if (const json::Value* m = doc.find("marker_id")) {
        if (!m->is_string()) {
            bad("'marker_id' must be a string");
        }
        check_marker_id(m->string);
        spec.marker_id = m->string;
    }
    for (std::size_t i = 0; i < roots->array.size(); ++i) {
        RootSpec root;
        try {
            root = parse_root(roots->array[i], vars, base);
        } catch (const std::invalid_argument& e) {
            bad("roots[" + std::to_string(i) + "]: " + e.what());
        }
        if (!root.opts.name.empty()) {
            for (const auto& other : spec.roots) {
                if (other.opts.name == root.opts.name) {
                    bad("roots[" + std::to_string(i) + "]: the root name '" + root.opts.name + "' is used twice");
                }
            }
        }
        spec.roots.push_back(std::move(root));
    }
    return spec;
}

} // namespace fsguard::detail
