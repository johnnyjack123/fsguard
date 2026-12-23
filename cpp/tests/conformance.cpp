// Conformance runner: executes conformance/vectors/*.json (format in conformance/README.md).
// SPDX-License-Identifier: MIT OR Apache-2.0
#include "json.hpp"
#include "support.hpp"

#include <fsguard/fsguard.hpp>

#include <algorithm>
#include <iostream>
#include <map>
#include <memory>
#include <set>
#include <sstream>
#include <vector>

#ifndef FSGUARD_VECTORS_DIR
#error "FSGUARD_VECTORS_DIR must point to conformance/vectors"
#endif

namespace json = fsguard::detail::json;

namespace {

#if defined(_WIN32)
const char* const kPlatform = "windows";
#elif defined(__APPLE__)
const char* const kPlatform = "macos";
#else
const char* const kPlatform = "linux";
#endif

struct Failure : std::runtime_error {
    using std::runtime_error::runtime_error;
};

// Thrown by the recording hook for vetoed operations; reported as the code "vetoed".
struct Vetoed : std::runtime_error {
    using std::runtime_error::runtime_error;
};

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
#ifdef _WIN32
    std::replace(path.begin(), path.end(), '\\', '/');
    auto lower = [](std::string v) {
        for (auto& c : v) {
            if (c >= 'A' && c <= 'Z') {
                c = static_cast<char>(c - 'A' + 'a');
            }
        }
        return v;
    };
    path = lower(path);
    std::string want = "/" + lower(end);
#else
    std::string want = "/" + end;
#endif
    return path.size() >= want.size() && path.compare(path.size() - want.size(), want.size(), want) == 0;
}

std::string replace_all(std::string s, const std::string& from, const std::string& to) {
    std::size_t pos = 0;
    while ((pos = s.find(from, pos)) != std::string::npos) {
        s.replace(pos, from.size(), to);
        pos += to.size();
    }
    return s;
}

std::string as_json(const std::string& s) {
    json::Value v;
    v.type = json::Type::string;
    v.string = s;
    return json::dump(v);
}

// ---- capabilities

std::set<std::string> detect_capabilities() {
    std::set<std::string> caps;
    fs::path probe = support::make_sandbox("fsguard-conf-probe-");
    std::error_code ec;
    fs::create_directory(probe / "dir", ec);
    support::write_file(probe / "file.txt", "x");

    fs::create_symlink(probe / "file.txt", probe / "flink", ec);
    bool file_link = !ec;
    ec.clear();
    fs::create_directory_symlink(probe / "dir", probe / "dlink", ec);
    if (file_link && !ec) {
        caps.insert("symlink");
    }
    ec.clear();
#ifdef _WIN32
    if (support::make_junction(probe / "junction", probe / "dir")) {
        caps.insert("junction");
    }
#endif
    fs::create_hard_link(probe / "file.txt", probe / "hlink", ec);
    if (!ec) {
        caps.insert("hardlink");
    }
    ec.clear();
    fs::create_directory(probe / "LongDirectoryName", ec);
    if (!ec && support::entry_exists(probe / "LONGDI~1")) {
        caps.insert("shortnames");
    }
    ec.clear();
    fs::create_directory(probe / "CaseProbe", ec);
    if (!ec) {
        caps.insert(support::entry_exists(probe / "caseprobe") ? "case-insensitive-fs" : "case-sensitive-fs");
    }
    support::remove_tree(probe);
    return caps;
}

// ---- JSON helpers

const json::Value& member(const json::Value& obj, const char* key) {
    const json::Value* v = obj.find(key);
    if (v == nullptr) {
        throw Failure(std::string("missing field '") + key + "'");
    }
    return *v;
}

std::string str_field(const json::Value& obj, const char* key, const std::string& fallback = {}) {
    const json::Value* v = obj.find(key);
    return v != nullptr && v->is_string() ? v->string : fallback;
}

bool bool_opt(const json::Value* options, const char* key, bool fallback) {
    if (options == nullptr) {
        return fallback;
    }
    const json::Value* v = options->find(key);
    return v != nullptr && v->is_bool() ? v->boolean : fallback;
}

std::optional<bool> opt_bool(const json::Value* options, const char* key) {
    if (options == nullptr) {
        return std::nullopt;
    }
    const json::Value* v = options->find(key);
    if (v == nullptr || !v->is_bool()) {
        return std::nullopt;
    }
    return v->boolean;
}

std::optional<std::uint64_t> opt_u64(const json::Value* options, const char* key) {
    if (options == nullptr) {
        return std::nullopt;
    }
    const json::Value* v = options->find(key);
    if (v == nullptr || !v->is_number()) {
        return std::nullopt;
    }
    return static_cast<std::uint64_t>(v->integer);
}

// ---- one vector

class Runner {
public:
    Runner(const json::Value& vector, std::string sandbox_utf8, fs::path sandbox)
        : vector_(vector), s_(std::move(sandbox_utf8)), sandbox_(std::move(sandbox)),
          guard_(std::make_unique<fsguard::Guard>()) {}

    void run() {
        if (const auto* setup = vector_.find("setup")) {
            for (const auto& entry : setup->array) {
                apply_setup(entry);
            }
        }
        if (const auto* policy = vector_.find("policy")) {
            guard_ = std::make_unique<fsguard::Guard>(load(*policy));
        }
        if (const auto* hook = vector_.find("hook")) {
            hooked_ = true;
            if (const auto* veto = hook->find("veto")) {
                for (const auto& op : veto->array) {
                    veto_->insert(op.string);
                }
            }
        }
        install_hook();
        const auto& steps = member(vector_, "steps").array;
        for (std::size_t i = 0; i < steps.size(); ++i) {
            try {
                run_step(steps[i]);
            } catch (const Failure& f) {
                throw Failure("step " + std::to_string(i + 1) + " (" + str_field(steps[i], "op") + " " +
                              sub(str_field(steps[i], "path")) + "): " + f.what());
            }
        }
        if (const auto* after = vector_.find("after")) {
            for (const auto& a : after->array) {
                check_after(a);
            }
        }
        grants_.clear();
        guard_.reset();
    }

private:
    const json::Value& vector_;
    std::string s_;
    fs::path sandbox_;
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

    void compare_events(const json::Value& expected) {
        std::vector<fsguard::Event> got = std::move(*events_);
        events_->clear();
        auto describe = [&] {
            std::string out;
            for (const auto& e : got) {
                out += std::string(out.empty() ? "" : ", ") + e.op + ":" + fsguard::code_name(e.code);
            }
            return "[" + out + "]";
        };
        if (got.size() != expected.array.size()) {
            throw Failure("expected " + std::to_string(expected.array.size()) + " events, got " +
                          std::to_string(got.size()) + " " + describe());
        }
        for (std::size_t i = 0; i < got.size(); ++i) {
            const fsguard::Event& e = got[i];
            const json::Value& want = expected.array[i];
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

    std::string sub(const std::string& text) const { return replace_all(text, "${S}", s_); }
    fs::path path_of(const std::string& text) const { return fsguard::u8path(sub(text)); }

    fsguard::Guard load(const json::Value& policy) const {
        return fsguard::Guard::from_policy_json(json::dump(policy), {{"S", s_}});
    }

    void apply_setup(const json::Value& e) {
        // "dir" doubles as the link-type flag of symlink entries, so links are matched first.
        if (const auto* l = e.find("symlink")) {
            fs::path link = support::below(sandbox_, l->string);
            fs::path target = support::below(sandbox_, member(e, "target").string);
            fs::create_directories(link.parent_path());
            if (bool_opt(&e, "dir", false)) {
                fs::create_directory_symlink(target, link);
            } else {
                fs::create_symlink(target, link);
            }
        } else if (const auto* j = e.find("junction")) {
#ifdef _WIN32
            fs::path link = support::below(sandbox_, j->string);
            fs::create_directories(link.parent_path());
            if (!support::make_junction(link, support::below(sandbox_, member(e, "target").string))) {
                throw Failure("cannot create junction " + j->string);
            }
#else
            throw Failure("junctions exist only on Windows: " + j->string);
#endif
        } else if (const auto* h = e.find("hardlink")) {
            fs::path link = support::below(sandbox_, h->string);
            fs::create_directories(link.parent_path());
            fs::create_hard_link(support::below(sandbox_, member(e, "target").string), link);
        } else if (const auto* d = e.find("dir")) {
            fs::create_directories(support::below(sandbox_, d->string));
        } else if (const auto* f = e.find("file")) {
            fs::path p = support::below(sandbox_, f->string);
            fs::create_directories(p.parent_path());
            support::write_file(p, str_field(e, "content"));
            if (bool_opt(&e, "readonly", false)) {
                // Read-only attribute on Windows, mode 0444 on POSIX; remove_tree clears it.
                fs::permissions(p, fs::perms::owner_write | fs::perms::group_write | fs::perms::others_write,
                                fs::perm_options::remove);
            }
        } else {
            throw Failure("unknown setup entry " + json::dump(e));
        }
    }

    void check_after(const json::Value& a) {
        if (const auto* v = a.find("exists")) {
            if (!support::entry_exists(support::below(sandbox_, v->string))) {
                throw Failure("after: expected '" + v->string + "' to exist");
            }
        } else if (const auto* m = a.find("missing")) {
            if (support::entry_exists(support::below(sandbox_, m->string))) {
                throw Failure("after: expected '" + m->string + "' to be missing");
            }
        } else if (const auto* c = a.find("content")) {
            fs::path p = support::below(sandbox_, c->string);
            std::string actual;
            try {
                actual = support::read_file(p);
            } catch (const std::exception&) {
                throw Failure("after: cannot read '" + c->string + "'");
            }
            if (actual != member(a, "equals").string) {
                throw Failure("after: '" + c->string + "' contains " + as_json(actual) + ", expected " +
                              as_json(member(a, "equals").string));
            }
        } else if (const auto* n = a.find("count")) {
            std::size_t count = 0;
            std::error_code ec;
            for (fs::directory_iterator it(support::below(sandbox_, n->string), ec), end; !ec && it != end;
                 it.increment(ec)) {
                ++count;
            }
            if (ec) {
                throw Failure("after: cannot list '" + n->string + "'");
            }
            auto expected = static_cast<std::size_t>(member(a, "equals").integer);
            if (count != expected) {
                throw Failure("after: '" + n->string + "' has " + std::to_string(count) + " entries, expected " +
                              std::to_string(expected));
            }
        } else {
            throw Failure("unknown after entry " + json::dump(a));
        }
    }

    // Performs the operation; success fields are compared by the caller through `result`.
    void perform(const json::Value& step, json::Value& result) {
        const std::string op = str_field(step, "op");
        const json::Value* options = step.find("options");
        const fs::path path = path_of(str_field(step, "path"));
        const std::string content = sub(str_field(step, "content"));
        auto& g = *guard_;
        result.type = json::Type::object;
        auto set = [&](const char* key, json::Value v) { result.object.emplace_back(key, std::move(v)); };
        auto string_value = [](std::string s) {
            json::Value v;
            v.type = json::Type::string;
            v.string = std::move(s);
            return v;
        };
        auto int_value = [](std::uint64_t n) {
            json::Value v;
            v.type = json::Type::number;
            v.is_integer = true;
            v.integer = static_cast<std::int64_t>(n);
            v.number = static_cast<double>(n);
            return v;
        };
        auto bool_value = [](bool b) {
            json::Value v;
            v.type = json::Type::boolean;
            v.boolean = b;
            return v;
        };

        if (op == "read") {
            set("content", string_value(g.read_text(path)));
        } else if (op == "write") {
            fsguard::WriteOptions o;
            o.atomic = bool_opt(options, "atomic", true);
            o.overwrite = bool_opt(options, "overwrite", true);
            o.create_parents = bool_opt(options, "create_parents", false);
            o.backup = opt_bool(options, "backup");
            g.write(path, content, o);
        } else if (op == "append") {
            fsguard::AppendOptions o;
            o.create = bool_opt(options, "create", true);
            g.append(path, content, o);
        } else if (op == "create_dir") {
            fsguard::DirOptions o;
            o.parents = bool_opt(options, "parents", false);
            o.exist_ok = bool_opt(options, "exist_ok", false);
            o.marker = bool_opt(options, "marker", false);
            g.create_dir(path, o);
        } else if (op == "list_dir") {
            json::Value names;
            names.type = json::Type::array;
            for (const auto& e : g.list_dir(path)) {
                names.array.push_back(string_value(e.name));
            }
            set("entries", names);
        } else if (op == "metadata") {
            fsguard::Metadata m = g.metadata(path);
            set("kind", string_value(fsguard::kind_name(m.kind)));
            set("size", int_value(m.size));
        } else if (op == "exists") {
            set("value", bool_value(g.exists(path)));
        } else if (op == "copy") {
            fsguard::CopyOptions o;
            o.overwrite = bool_opt(options, "overwrite", false);
            g.copy(path, path_of(str_field(step, "target")), o);
        } else if (op == "rename") {
            fsguard::RenameOptions o;
            o.overwrite = bool_opt(options, "overwrite", false);
            g.rename(path, path_of(str_field(step, "target")), o);
        } else if (op == "delete_file" || op == "delete_dir") {
            fsguard::DeleteOptions o;
            o.permanent = bool_opt(options, "permanent", false);
            if (op == "delete_file") {
                g.delete_file(path, o);
            } else {
                g.delete_dir(path, o);
            }
        } else if (op == "delete_tree") {
            fsguard::TreeOptions o;
            o.max_files = opt_u64(options, "max_files");
            o.max_bytes = opt_u64(options, "max_bytes");
            o.require_marker = opt_bool(options, "require_marker");
            o.contents_only = bool_opt(options, "contents_only", false);
            o.missing_ok = bool_opt(options, "missing_ok", false);
            o.permanent = bool_opt(options, "permanent", false);
            fsguard::DeleteStats st = g.delete_tree(path, o);
            json::Value stats;
            stats.type = json::Type::object;
            stats.object.emplace_back("files", int_value(st.files));
            stats.object.emplace_back("dirs", int_value(st.dirs));
            stats.object.emplace_back("bytes", int_value(st.bytes));
            set("stats", stats);
        } else if (op == "open") {
            fsguard::File f = g.open(path, str_field(step, "mode"));
            if (step.find("content") != nullptr) {
                f.write(content);
            } else {
                std::vector<std::uint8_t> bytes = f.read_all();
                set("content", string_value(std::string(bytes.begin(), bytes.end())));
            }
            f.close();
        } else if (op == "explain") {
            std::optional<fs::path> target;
            if (step.find("target") != nullptr) {
                target = path_of(str_field(step, "target"));
            }
            fsguard::Decision d = g.explain(str_field(step, "for"), path, target);
            set("allowed", bool_value(d.allowed));
            set("code", string_value(fsguard::code_name(d.code)));
        } else if (op == "safe_join") {
            std::vector<std::string> parts;
            for (const auto& p : member(step, "parts").array) {
                parts.push_back(sub(p.string));
            }
            set("path", string_value(fsguard::to_utf8(fsguard::safe_join(path_of(str_field(step, "base")), parts))));
        } else if (op == "add_root") {
            const json::Value& root = member(step, "root");
            fsguard::Perms perms = perms_of(root.find("perms"));
            fsguard::RootOptions o;
            o.name = str_field(root, "name");
            if (const auto* d = root.find("deny")) {
                for (const auto& pat : d->array) {
                    o.deny.push_back(pat.string);
                }
            }
            o.quota_bytes = opt_u64(&root, "quota_bytes");
            o.create = bool_opt(&root, "create", false);
            o.backup = bool_opt(&root, "backup", false);
            g.add_root(path_of(str_field(root, "path")), perms, o);
        } else if (op == "remove_root") {
            g.remove_root(str_field(step, "name"));
        } else if (op == "load_policy") {
            auto fresh = std::make_unique<fsguard::Guard>(load(member(step, "policy")));
            guard_ = std::move(fresh);
            install_hook();
        } else if (op == "grant") {
            grants_[str_field(step, "as")] = g.grant(path, perms_of(step.find("perms")));
        } else if (op == "revoke") {
            auto it = grants_.find(str_field(step, "grant"));
            if (it == grants_.end()) {
                throw Failure("no grant named '" + str_field(step, "grant") + "'");
            }
            it->second.revoke();
        } else if (op == "events") {
            compare_events(member(member(step, "expect"), "events"));
        } else {
            throw Failure("unknown op '" + op + "'");
        }
    }

    static std::string normalize_sep(std::string s) {
#ifdef _WIN32
        std::replace(s.begin(), s.end(), '\\', '/');
#endif
        return s;
    }

    void run_step(const json::Value& step) {
        const json::Value& expect = member(step, "expect");
        const std::string op = str_field(step, "op");
        json::Value result;
        std::optional<std::string> error;
        std::string error_message;
        try {
            perform(step, result);
        } catch (const fsguard::Error& e) {
            error = e.code_name();
            error_message = e.what();
        } catch (const Vetoed& e) {
            error = "vetoed";
            error_message = e.what();
        } catch (const Failure&) {
            throw;
        } catch (const std::exception& e) {
            throw Failure(std::string("unexpected exception: ") + e.what());
        }
        if (const auto* code = expect.find("error")) {
            if (!error) {
                throw Failure("expected error " + code->string + ", but the operation succeeded");
            }
            if (*error != code->string) {
                throw Failure("expected error " + code->string + ", got " + *error + " (" + error_message + ")");
            }
            return;
        }
        if (error) {
            throw Failure("expected success, got " + *error + " (" + error_message + ")");
        }
        for (const auto& field : expect.object) {
            const std::string& key = field.first;
            if (key == "ok" || (op == "events" && key == "events")) {
                continue;
            }
            const json::Value* actual = result.find(key.c_str());
            if (actual == nullptr) {
                throw Failure("no result field '" + key + "' for op " + op);
            }
            json::Value want = field.second;
            if (want.is_string()) {
                want.string = sub(want.string);
            }
            std::string a = json::dump(*actual);
            std::string w = json::dump(want);
            if (op == "safe_join" && key == "path") {
                a = normalize_sep(actual->string);
                w = normalize_sep(want.string);
            }
            if (want.is_object() && actual->is_object()) {
                // Compare only the fields the vector names.
                for (const auto& sub_field : want.object) {
                    const json::Value* got = actual->find(sub_field.first.c_str());
                    if (got == nullptr || json::dump(*got) != json::dump(sub_field.second)) {
                        throw Failure(key + ": expected " + w + ", got " + a);
                    }
                }
                continue;
            }
            if (a != w) {
                throw Failure(key + ": expected " + w + ", got " + a);
            }
        }
    }
};

} // namespace

int main(int argc, char** argv) {
    fs::path dir = fsguard::u8path(argc > 1 ? argv[1] : FSGUARD_VECTORS_DIR);
    std::string only = argc > 2 ? argv[2] : "";
    std::vector<fs::path> files;
    for (const auto& entry : fs::directory_iterator(dir)) {
        if (entry.path().extension() == ".json") {
            files.push_back(entry.path());
        }
    }
    std::sort(files.begin(), files.end());
    if (files.empty()) {
        std::cerr << "conformance: no vectors in " << fsguard::to_utf8(dir) << "\n";
        return 2;
    }

    const std::set<std::string> caps = detect_capabilities();
    std::cout << "conformance: platform " << kPlatform << ", capabilities:";
    for (const auto& c : caps) {
        std::cout << " " << c;
    }
    std::cout << "\n";

    int passed = 0;
    int failed = 0;
    int skipped = 0;
    for (const auto& file : files) {
        json::Value doc;
        try {
            doc = json::parse(support::read_file(file));
        } catch (const std::exception& e) {
            std::cout << "FAIL " << fsguard::to_utf8(file.filename()) << ": " << e.what() << "\n";
            ++failed;
            continue;
        }
        for (const auto& vector : member(doc, "vectors").array) {
            const std::string id = str_field(vector, "id");
            if (!only.empty() && id.find(only) == std::string::npos) {
                continue;
            }
            if (const auto* platforms = vector.find("platforms")) {
                bool match = false;
                for (const auto& p : platforms->array) {
                    match = match || p.string == kPlatform;
                }
                if (!match) {
                    std::cout << "SKIP " << id << ": not for " << kPlatform << "\n";
                    ++skipped;
                    continue;
                }
            }
            std::string missing;
            if (const auto* requires_ = vector.find("requires")) {
                for (const auto& r : requires_->array) {
                    if (caps.count(r.string) == 0) {
                        missing += (missing.empty() ? "" : ", ") + r.string;
                    }
                }
            }
            if (!missing.empty()) {
                std::cout << "SKIP " << id << ": missing capability " << missing << "\n";
                ++skipped;
                continue;
            }
            fs::path sandbox = support::make_sandbox("fsguard-conf-");
            try {
                Runner(vector, fsguard::to_utf8(sandbox), sandbox).run();
                ++passed;
            } catch (const std::exception& e) {
                std::cout << "FAIL " << id << ": " << e.what() << "\n";
                ++failed;
            }
            support::remove_tree(sandbox);
        }
    }
    std::cout << "conformance: " << passed << " passed, " << failed << " failed, " << skipped << " skipped\n";
    return failed == 0 ? 0 : 1;
}
