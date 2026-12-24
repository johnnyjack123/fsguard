// Strict format check of a conformance vector (runner rule 2 of conformance/README.md). Mirrors
// lint_vector in tools/conformance.py, plus the value types the runner relies on, so that a field
// the runner would misread fails the vector instead of being ignored.
// SPDX-License-Identifier: MIT OR Apache-2.0
#pragma once

#include "json.hpp"

#include <algorithm>
#include <cstdint>
#include <initializer_list>
#include <string>
#include <utility>
#include <vector>

namespace vector_format {

namespace json = fsguard::detail::json;

using Names = std::vector<std::string>;
using Table = std::vector<std::pair<std::string, Names>>;

inline bool has(const Names& names, const std::string& name) {
    return std::find(names.begin(), names.end(), name) != names.end();
}

inline const Names* lookup(const Table& table, const std::string& key) {
    for (const auto& entry : table) {
        if (entry.first == key) {
            return &entry.second;
        }
    }
    return nullptr;
}

inline const Names& platforms() {
    static const Names v = {"windows", "linux", "macos"};
    return v;
}

inline const Names& top_keys() {
    static const Names v = {"id", "description", "platforms", "requires", "setup",
                            "policy", "hook", "steps", "after"};
    return v;
}

// Setup kinds in the order they are recognised ("dir" is also a flag of "symlink").
inline const Table& setup_kinds() {
    static const Table v = {
        {"symlink", {"symlink", "target", "dir"}}, {"junction", {"junction", "target"}},
        {"hardlink", {"hardlink", "target"}},      {"chmod", {"chmod", "mode"}},
        {"file", {"file", "content", "readonly"}}, {"dir", {"dir"}},
    };
    return v;
}

inline const Table& after_kinds() {
    static const Table v = {
        {"exists", {"exists"}},           {"missing", {"missing"}},     {"content", {"content", "equals"}},
        {"count", {"count", "equals"}}, {"mode", {"mode", "equals"}},   {"names", {"names", "like"}},
    };
    return v;
}

inline const Table& ops() {
    static const Table v = {
        {"read", {}},
        {"write", {"content", "options"}},
        {"append", {"content", "options"}},
        {"create_dir", {"options"}},
        {"list_dir", {}},
        {"metadata", {}},
        {"exists", {}},
        {"copy", {"target", "options"}},
        {"rename", {"target", "options"}},
        {"delete_file", {"options"}},
        {"delete_dir", {"options"}},
        {"delete_tree", {"options"}},
        {"open", {"mode", "content"}},
        {"explain", {"for", "target"}},
        {"canonical", {}},
        {"safe_join", {"base", "parts"}},
        {"add_root", {"root"}},
        {"remove_root", {"name"}},
        {"load_policy", {"policy", "policy_text", "vars"}},
        {"grant", {"perms", "as"}},
        {"revoke", {"grant"}},
        {"events", {}},
        {"confinement", {}},
    };
    return v;
}

// Fields an op cannot do without (the lint leaves these to the runners).
inline const Table& required() {
    static const Table v = {
        {"open", {"mode"}},      {"explain", {"for"}},       {"safe_join", {"base", "parts"}},
        {"add_root", {"root"}}, {"remove_root", {"name"}}, {"grant", {"as"}},
        {"revoke", {"grant"}},
    };
    return v;
}

inline const Table& success_fields() {
    static const Table v = {
        {"read", {"content"}},       {"list_dir", {"entries", "paths"}}, {"metadata", {"kind", "size"}},
        {"exists", {"value"}},       {"delete_tree", {"stats"}},         {"open", {"content"}},
        {"canonical", {"path"}},     {"safe_join", {"path"}},            {"events", {"events"}},
        {"confinement", {"failed"}},
    };
    return v;
}

// The spec's options per operation (spec section 6): boolean ones and integer ones.
inline const Table& bool_options() {
    static const Table v = {
        {"write", {"atomic", "overwrite", "create_parents", "backup", "fsync"}},
        {"append", {"create"}},
        {"create_dir", {"parents", "exist_ok", "marker"}},
        {"copy", {"overwrite"}},
        {"rename", {"overwrite"}},
        {"delete_file", {"permanent"}},
        {"delete_dir", {"permanent"}},
        {"delete_tree", {"require_marker", "contents_only", "missing_ok", "permanent"}},
    };
    return v;
}

inline const Table& uint_options() {
    static const Table v = {{"delete_tree", {"max_files", "max_bytes"}}};
    return v;
}

inline const Names& event_keys() {
    static const Names v = {"op", "allowed", "code", "root", "dry_run", "path_end", "target_end"};
    return v;
}

inline const Names& error_codes() {
    static const Names v = {
        "outside-roots",     "permission-missing", "denied-by-pattern",     "link-in-path",
        "hard-link",         "proc-path",          "root-protected",        "special-file",
        "invalid-path",      "ambiguous-path",     "device-namespace",      "alternate-data-stream",
        "trailing-dot-or-space", "device-name",    "absolute-path",         "parent-reference",
        "quota-exceeded",    "delete-limit-exceeded", "marker-missing",     "not-found",
        "already-exists",    "is-a-directory",     "not-a-directory",       "directory-not-empty",
        "cross-device",      "io-error",           "race-detected",         "invalid-policy",
        "unsupported",       "vetoed",
    };
    return v;
}

inline bool is_uint(const json::Value& v) {
    return v.is_number() && v.is_integer && v.integer >= 0;
}

// Parses permission bits written as an octal string ("640").
inline bool parse_mode(const std::string& s, unsigned& out) {
    if (s.empty() || s.size() > 4) {
        return false;
    }
    unsigned mode = 0;
    for (char c : s) {
        if (c < '0' || c > '7') {
            return false;
        }
        mode = mode * 8 + static_cast<unsigned>(c - '0');
    }
    out = mode;
    return true;
}

class Checker {
public:
    explicit Checker(const Names& capabilities) : capabilities_(capabilities) {}

    // Everything about the vector that conformance/README.md does not define; empty if valid.
    std::vector<std::string> check(const json::Value& v) {
        errs_.clear();
        if (!v.is_object()) {
            bad("a vector must be an object");
            return errs_;
        }
        for (const auto& m : v.object) {
            if (!has(top_keys(), m.first)) {
                bad("unknown top-level key '" + m.first + "'");
            }
        }
        const json::Value* id = v.find("id");
        if (id == nullptr || !id->is_string() || id->string.empty()) {
            bad("missing id");
        }
        str_type(v, "description", "vector");
        for (const auto& p : string_list(v.find("platforms"), "platforms")) {
            if (!has(platforms(), p)) {
                bad("unknown platform '" + p + "'");
            }
        }
        const Names requires_ = string_list(v.find("requires"), "requires");
        for (const auto& r : requires_) {
            if (!has(capabilities_, r)) {
                bad("unknown capability '" + r + "'");
            }
        }
        for (const json::Value* s : objects(v.find("setup"), "setup")) {
            setup(*s, requires_);
        }
        const json::Value* policy = v.find("policy");
        if (policy != nullptr && !policy->is_object()) {
            bad("policy must be an object");
        }
        if (const json::Value* hook = v.find("hook")) {
            bool ok = hook->is_object();
            for (const auto& m : hook->object) {
                ok = ok && m.first == "veto";
            }
            if (ok) {
                string_list(hook->find("veto"), "hook veto");
            } else {
                bad("unsupported hook");
            }
        }
        const auto steps = objects(v.find("steps"), "steps");
        if (steps.empty()) {
            bad("missing steps");
        }
        for (std::size_t i = 0; i < steps.size(); ++i) {
            step(i, *steps[i]);
        }
        for (const json::Value* a : objects(v.find("after"), "after")) {
            after(*a, requires_);
        }
        return errs_;
    }

private:
    const Names& capabilities_;
    std::vector<std::string> errs_;

    void bad(const std::string& msg) { errs_.push_back(msg); }

    void str_type(const json::Value& o, const char* key, const std::string& what) {
        const json::Value* v = o.find(key);
        if (v != nullptr && !v->is_string()) {
            bad(what + ": '" + key + "' must be a string");
        }
    }

    void bool_type(const json::Value& o, const char* key, const std::string& what) {
        const json::Value* v = o.find(key);
        if (v != nullptr && !v->is_bool()) {
            bad(what + ": '" + key + "' must be a boolean");
        }
    }

    void uint_type(const json::Value& o, const char* key, const std::string& what) {
        const json::Value* v = o.find(key);
        if (v != nullptr && !is_uint(*v)) {
            bad(what + ": '" + key + "' must be a non-negative integer");
        }
    }

    Names string_list(const json::Value* v, const std::string& what) {
        Names out;
        if (v == nullptr) {
            return out;
        }
        bool ok = v->is_array();
        for (const auto& x : v->array) {
            ok = ok && x.is_string();
        }
        if (!ok) {
            bad(what + " must be a list of strings");
            return out;
        }
        for (const auto& x : v->array) {
            out.push_back(x.string);
        }
        return out;
    }

    std::vector<const json::Value*> objects(const json::Value* v, const std::string& what) {
        std::vector<const json::Value*> out;
        if (v == nullptr) {
            return out;
        }
        bool ok = v->is_array();
        for (const auto& x : v->array) {
            ok = ok && x.is_object();
        }
        if (!ok) {
            bad(what + " must be a list of objects");
            return out;
        }
        for (const auto& x : v->array) {
            out.push_back(&x);
        }
        return out;
    }

    void setup(const json::Value& s, const Names& requires_) {
        const std::pair<std::string, Names>* kind = nullptr;
        for (const auto& k : setup_kinds()) {
            if (s.find(k.first) != nullptr) {
                kind = &k;
                break;
            }
        }
        bool known_keys = kind != nullptr;
        for (const auto& m : s.object) {
            known_keys = known_keys && has(kind->second, m.first);
        }
        if (!known_keys) {
            bad("unsupported setup entry " + json::dump(s));
            return;
        }
        const std::string& name = kind->first;
        const std::string what = "setup " + name;
        str_type(s, name.c_str(), what);
        if (name == "symlink" || name == "junction" || name == "hardlink") {
            const json::Value* target = s.find("target");
            if (target == nullptr || !target->is_string()) {
                bad(what + ": 'target' must be a string");
            }
            bool_type(s, "dir", what);
        } else if (name == "chmod") {
            const json::Value* mode = s.find("mode");
            unsigned bits = 0;
            if (mode == nullptr || !mode->is_string() || !parse_mode(mode->string, bits)) {
                bad(what + ": 'mode' must be an octal string");
            }
            if (!has(requires_, "posix-modes")) {
                bad("chmod setup needs requires: posix-modes");
            }
        } else if (name == "file") {
            str_type(s, "content", what);
            bool_type(s, "readonly", what);
        }
    }

    void after(const json::Value& a, const Names& requires_) {
        const std::pair<std::string, Names>* kind = nullptr;
        for (const auto& k : after_kinds()) {
            if (a.find(k.first) != nullptr) {
                kind = &k;
                break;
            }
        }
        bool exact = kind != nullptr && a.object.size() == kind->second.size();
        for (const auto& m : a.object) {
            exact = exact && has(kind->second, m.first);
        }
        if (!exact) {
            bad("unsupported after entry " + json::dump(a));
            return;
        }
        const std::string& name = kind->first;
        const std::string what = "after " + name;
        str_type(a, name.c_str(), what);
        if (name == "content") {
            str_type(a, "equals", what);
        } else if (name == "count") {
            uint_type(a, "equals", what);
        } else if (name == "names") {
            str_type(a, "like", what);
        } else if (name == "mode") {
            const json::Value* eq = a.find("equals");
            unsigned bits = 0;
            if (!eq->is_string() || !parse_mode(eq->string, bits)) {
                bad(what + ": 'equals' must be an octal string");
            }
            if (!has(requires_, "posix-modes")) {
                bad("mode check needs requires: posix-modes");
            }
        }
    }

    void step(std::size_t i, const json::Value& s) {
        std::string at = "step " + std::to_string(i + 1);
        const json::Value* op_value = s.find("op");
        if (op_value == nullptr || !op_value->is_string()) {
            bad(at + ": missing op");
            return;
        }
        const std::string& op = op_value->string;
        const Names* fields = lookup(ops(), op);
        if (fields == nullptr) {
            bad(at + ": unknown op '" + op + "'");
            return;
        }
        at += " (" + op + ")";
        for (const auto& m : s.object) {
            if (m.first != "op" && m.first != "path" && m.first != "expect" && !has(*fields, m.first)) {
                bad(at + ": unknown field '" + m.first + "'");
            }
        }
        if (const Names* req = lookup(required(), op)) {
            for (const auto& k : *req) {
                if (s.find(k) == nullptr) {
                    bad(at + ": missing field '" + k + "'");
                }
            }
        }
        for (const char* k : {"path", "target", "content", "mode", "for", "base", "name", "as", "grant",
                              "policy_text"}) {
            str_type(s, k, at);
        }
        if (const json::Value* parts = s.find("parts")) {
            bool ok = parts->is_array();
            for (const auto& p : parts->array) {
                ok = ok && p.is_string();
            }
            if (!ok) {
                bad(at + ": 'parts' must be a list of strings");
            }
        }
        if (const json::Value* perms = s.find("perms")) {
            bool ok = perms->is_string() || perms->is_array();
            for (const auto& p : perms->array) {
                ok = ok && p.is_string();
            }
            if (!ok) {
                bad(at + ": 'perms' must be a string or a list of strings");
            }
        }
        for (const char* k : {"root", "policy"}) {
            const json::Value* v = s.find(k);
            if (v != nullptr && !v->is_object()) {
                bad(at + ": '" + k + "' must be an object");
            }
        }
        if (const json::Value* vars = s.find("vars")) {
            bool ok = vars->is_object();
            for (const auto& m : vars->object) {
                ok = ok && m.second.is_string();
            }
            if (!ok) {
                bad(at + ": 'vars' must be an object of strings");
            }
        }
        if (op == "load_policy" && (s.find("policy") != nullptr) == (s.find("policy_text") != nullptr)) {
            bad(at + ": load_policy needs exactly one of policy, policy_text");
        }
        if (const json::Value* options = s.find("options")) {
            check_options(op, *options, at);
        }
        expect(op, s.find("expect"), at);
    }

    void check_options(const std::string& op, const json::Value& o, const std::string& at) {
        if (!o.is_object()) {
            bad(at + ": 'options' must be an object");
            return;
        }
        static const Names none;
        const Names* bools = lookup(bool_options(), op);
        const Names* uints = lookup(uint_options(), op);
        for (const auto& m : o.object) {
            if (has(bools != nullptr ? *bools : none, m.first)) {
                if (!m.second.is_bool()) {
                    bad(at + ": option '" + m.first + "' must be a boolean");
                }
            } else if (has(uints != nullptr ? *uints : none, m.first)) {
                if (!is_uint(m.second)) {
                    bad(at + ": option '" + m.first + "' must be a non-negative integer");
                }
            } else {
                bad(at + ": unknown option '" + m.first + "'");
            }
        }
    }

    void expect(const std::string& op, const json::Value* exp, const std::string& at) {
        if (exp == nullptr || !exp->is_object() || exp->object.empty()) {
            bad(at + ": missing expect");
            return;
        }
        const std::string what = at + ": expect";
        if (op == "explain") {
            for (const auto& m : exp->object) {
                if (m.first != "allowed" && m.first != "code") {
                    bad(at + ": explain expects allowed/code");
                }
            }
            bool_type(*exp, "allowed", what);
            str_type(*exp, "code", what);
            return;
        }
        if (const json::Value* ok = exp->find("ok")) {
            static const Names none;
            const Names* fields = lookup(success_fields(), op);
            std::string extra;
            for (const auto& m : exp->object) {
                if (m.first != "ok" && !has(fields != nullptr ? *fields : none, m.first)) {
                    extra += (extra.empty() ? "" : ", ") + m.first;
                }
            }
            if (!ok->is_bool() || !ok->boolean || !extra.empty()) {
                bad(at + ": unsupported success fields [" + extra + "]");
            }
            success_types(*exp, what);
        } else if (const json::Value* error = exp->find("error")) {
            std::vector<const json::Value*> codes;
            if (error->is_array()) {
                for (const auto& c : error->array) {
                    codes.push_back(&c);
                }
            } else {
                codes.push_back(error);
            }
            if (exp->object.size() != 1 || codes.empty()) {
                bad(at + ": malformed error expectation");
            }
            for (const json::Value* c : codes) {
                if (!c->is_string() || !has(error_codes(), c->string)) {
                    bad(at + ": unknown error code " + json::dump(*c));
                }
            }
        } else {
            const json::Value* any = exp->find("error_any");
            if (exp->object.size() != 1 || any == nullptr || !any->is_bool() || !any->boolean) {
                bad(at + ": malformed expect " + json::dump(*exp));
            }
        }
    }

    void success_types(const json::Value& exp, const std::string& what) {
        for (const char* k : {"content", "kind", "path"}) {
            str_type(exp, k, what);
        }
        uint_type(exp, "size", what);
        uint_type(exp, "failed", what);
        bool_type(exp, "value", what);
        for (const char* k : {"entries", "paths"}) {
            if (const json::Value* list = exp.find(k)) {
                string_list(list, what + " '" + k + "'");
            }
        }
        if (const json::Value* stats = exp.find("stats")) {
            bool ok = stats->is_object();
            for (const auto& m : stats->object) {
                ok = ok && (m.first == "files" || m.first == "dirs" || m.first == "bytes") && is_uint(m.second);
            }
            if (!ok) {
                bad(what + ": 'stats' must be an object of files, dirs, bytes");
            }
        }
        if (const json::Value* events = exp.find("events")) {
            for (const json::Value* e : objects(events, what + " events")) {
                std::string unknown;
                for (const auto& m : e->object) {
                    if (!has(event_keys(), m.first)) {
                        unknown += (unknown.empty() ? "" : ", ") + m.first;
                    }
                }
                if (!unknown.empty()) {
                    bad(what + ": unknown event keys [" + unknown + "]");
                }
                for (const char* k : {"op", "code", "root", "path_end", "target_end"}) {
                    str_type(*e, k, what);
                }
                for (const char* k : {"allowed", "dry_run"}) {
                    bool_type(*e, k, what);
                }
            }
        }
    }
};

} // namespace vector_format
