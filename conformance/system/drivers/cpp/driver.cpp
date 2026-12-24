// Tier-2 driver for fsguard (C++): runs a JSON request of operations, prints JSON results.
// Protocol: conformance/system/README.md ("Drivers"). `prep` and the sync files deliberately use
// std::filesystem: they belong to the harness, not to the code under test.
#include <fsguard/fsguard.hpp>
#include "json.hpp"

#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <optional>
#include <sstream>
#include <thread>

namespace fs = std::filesystem;
namespace J = fsguard::detail::json;

static std::string str(const J::Value& v, const char* k) {
    const J::Value* x = v.find(k);
    return x && x->is_string() ? x->string : std::string();
}
static bool has(const J::Value& v, const char* k) { return v.find(k) != nullptr; }
static bool bo(const J::Value* o, const char* k, bool d) {
    if (!o) return d;
    const J::Value* x = o->find(k);
    return x && x->is_bool() ? x->boolean : d;
}
static std::optional<bool> bopt(const J::Value* o, const char* k) {
    if (!o) return std::nullopt;
    const J::Value* x = o->find(k);
    if (x && x->is_bool()) return x->boolean;
    return std::nullopt;
}
static std::optional<std::uint64_t> uopt(const J::Value* o, const char* k) {
    if (!o) return std::nullopt;
    const J::Value* x = o->find(k);
    if (x && x->is_number()) return static_cast<std::uint64_t>(x->number);
    return std::nullopt;
}
static std::string esc(const std::string& s) {
    J::Value v;
    v.type = J::Type::string;
    v.string = s;
    return J::dump(v);
}
static void prep(const J::Value* cmds) {
    if (!cmds || !cmds->is_array()) return;
    for (const auto& c : cmds->array) {
        std::error_code ec;
        if (has(c, "mkdir")) {
            fs::create_directories(fsguard::u8path(str(c, "mkdir")), ec);
        } else if (has(c, "file")) {
            std::ofstream f(fsguard::u8path(str(c, "file")), std::ios::binary);
            f << str(c, "content");
        } else if (has(c, "remove")) {
            fs::remove(fsguard::u8path(str(c, "remove")), ec);
        }
    }
}

// Pause protocol with the attacker: no swap is in flight while `prep` runs.
static void sync_pause(const std::string& d, std::uint64_t i) {
    if (d.empty()) return;
    { std::ofstream f(fsguard::u8path(d + "/pause." + std::to_string(i))); }
    auto t = std::chrono::steady_clock::now();
    while (!fs::exists(fsguard::u8path(d + "/paused." + std::to_string(i))) &&
           std::chrono::steady_clock::now() - t < std::chrono::seconds(10))
        std::this_thread::sleep_for(std::chrono::microseconds(200));
}
static void sync_resume(const std::string& d, std::uint64_t i) {
    if (d.empty()) return;
    std::error_code ec;
    fs::remove(fsguard::u8path(d + "/paused." + std::to_string(i)), ec);
    fs::remove(fsguard::u8path(d + "/pause." + std::to_string(i)), ec);
}

static std::string mode_of(const fs::path& p) {
#ifdef _WIN32
    (void)p;
    return "null";
#else
    std::error_code ec;
    auto st = fs::symlink_status(p, ec);
    if (ec) return "null";
    char buf[16];
    std::snprintf(buf, sizeof buf, "\"0o%o\"", static_cast<unsigned>(st.permissions()) & 07777u);
    return buf;
#endif
}

static std::string perform(fsguard::Guard& g, const J::Value& st) {
    std::string op = str(st, "op");
    fs::path path = fsguard::u8path(str(st, "path"));
    fs::path target = fsguard::u8path(str(st, "target"));
    std::string content = str(st, "content");
    const J::Value* o = st.find("options");
    if (op == "read") return "{\"content\":" + esc(g.read_text(path)) + "}";
    if (op == "write") {
        fsguard::WriteOptions w;
        w.atomic = bo(o, "atomic", true);
        w.overwrite = bo(o, "overwrite", true);
        w.create_parents = bo(o, "create_parents", false);
        w.backup = bopt(o, "backup");
        w.fsync = bo(o, "fsync", false);
        g.write(path, content, w);
        return "{}";
    }
    if (op == "append") {
        fsguard::AppendOptions a;
        a.create = bo(o, "create", true);
        g.append(path, content, a);
        return "{}";
    }
    if (op == "create_dir") {
        fsguard::DirOptions d;
        d.parents = bo(o, "parents", false);
        d.exist_ok = bo(o, "exist_ok", false);
        d.marker = bo(o, "marker", false);
        g.create_dir(path, d);
        return "{}";
    }
    if (op == "list_dir") {
        std::string names = "[", kinds = "{";
        bool first = true;
        for (const auto& e : g.list_dir(path)) {
            if (!first) { names += ","; kinds += ","; }
            first = false;
            names += esc(e.name);
            kinds += esc(e.name) + ":" + esc(fsguard::kind_name(e.kind));
        }
        return "{\"entries\":" + names + "],\"kinds\":" + kinds + "}}";
    }
    if (op == "metadata") {
        auto m = g.metadata(path);
        return std::string("{\"kind\":\"") + fsguard::kind_name(m.kind) + "\",\"size\":" + std::to_string(m.size) + "}";
    }
    if (op == "exists") return std::string("{\"value\":") + (g.exists(path) ? "true" : "false") + "}";
    if (op == "copy") {
        fsguard::CopyOptions c;
        c.overwrite = bo(o, "overwrite", false);
        g.copy(path, target, c);
        return "{}";
    }
    if (op == "rename") {
        fsguard::RenameOptions r;
        r.overwrite = bo(o, "overwrite", false);
        g.rename(path, target, r);
        return "{}";
    }
    if (op == "delete_file") {
        fsguard::DeleteOptions d;
        d.permanent = bo(o, "permanent", false);
        g.delete_file(path, d);
        return "{}";
    }
    if (op == "delete_dir") {
        fsguard::DeleteOptions d;
        d.permanent = bo(o, "permanent", false);
        g.delete_dir(path, d);
        return "{}";
    }
    if (op == "delete_tree") {
        fsguard::TreeOptions t;
        t.max_files = uopt(o, "max_files");
        t.max_bytes = uopt(o, "max_bytes");
        t.require_marker = bopt(o, "require_marker");
        t.contents_only = bo(o, "contents_only", false);
        t.missing_ok = bo(o, "missing_ok", false);
        t.permanent = bo(o, "permanent", false);
        auto s = g.delete_tree(path, t);
        return "{\"stats\":{\"files\":" + std::to_string(s.files) + ",\"dirs\":" + std::to_string(s.dirs) +
               ",\"bytes\":" + std::to_string(s.bytes) + "}}";
    }
    if (op == "open") {
        auto f = g.open(path, str(st, "mode"));
        if (has(st, "content")) {
            f.write(content);
            f.close();
            return "{}";
        }
        auto bytes = f.read_all();
        return "{\"content\":" + esc(std::string(bytes.begin(), bytes.end())) + "}";
    }
    if (op == "temp_file" || op == "temp_dir") {
        g.enable_temp();
        fs::path p = op == "temp_file" ? g.temp_file("t", ".tmp") : g.temp_dir("d");
        return "{\"path\":" + esc(fsguard::to_utf8(p)) + ",\"mode\":" + mode_of(p) + ",\"parent_mode\":" +
               mode_of(p.parent_path()) + "}";
    }
    if (op == "close") {
        g.close();
        return "{}";
    }
    if (op == "explain") {
        auto d = has(st, "target") ? g.explain(str(st, "for"), path, target) : g.explain(str(st, "for"), path);
        return std::string("{\"allowed\":") + (d.allowed ? "true" : "false") + ",\"code\":\"" + fsguard::code_name(d.code) +
               "\",\"path\":" + esc(fsguard::to_utf8(d.path)) + "}";
    }
    throw std::runtime_error("bad op " + op);
}

static std::pair<std::string, std::string> run(fsguard::Guard& g, const J::Value& st, std::string& value) {
    try {
        value = perform(g, st);
        return {"ok", ""};
    } catch (const fsguard::Error& e) {
        return {e.code_name(), e.what()};
    } catch (const std::exception& e) {
        return {"exception:std", e.what()};
    }
}

int main(int argc, char** argv) {
    if (argc < 2) return 2;
    std::ifstream in(argv[1], std::ios::binary);
    std::stringstream ss;
    ss << in.rdbuf();
    J::Value req = J::parse(ss.str());
    const J::Value* pol = req.find("policy");
    std::optional<fsguard::Guard> g;
    try {
        g.emplace(fsguard::Guard::from_policy_json(J::dump(*pol)));
    } catch (const fsguard::Error& e) {
        std::cout << "{\"policy_error\":\"" << e.code_name() << "\",\"msg\":" << esc(e.what()) << "}\n";
        return 0;
    }
    std::string out = "[";
    bool first = true;
    for (const auto& st : req.find("steps")->array) {
        if (!first) out += ",";
        first = false;
        const J::Value* rp = st.find("repeat");
        std::uint64_t repeat = rp && rp->is_number() ? static_cast<std::uint64_t>(rp->number) : 1;
        std::string until = str(st, "until_file");
        if (repeat == 1 && until.empty()) {
            prep(st.find("prep"));
            std::string v;
            auto [c, m] = run(*g, st, v);
            out += c == "ok" ? "{\"ok\":true,\"value\":" + v + "}" : "{\"error\":" + esc(c) + ",\"msg\":" + esc(m) + "}";
            continue;
        }
        std::map<std::string, std::uint64_t> counts;
        std::map<std::string, std::string> msgs;
        std::uint64_t i = 0;
        while ((until.empty() || !fs::exists(fsguard::u8path(until))) && i < repeat) {
            sync_pause(str(st, "sync"), i);
            prep(st.find("prep"));
            sync_resume(str(st, "sync"), i);
            std::string v;
            auto [c, m] = run(*g, st, v);
            if (c == "ok") {
                try {
                    J::Value pv = J::parse(v);
                    if (const J::Value* cv = pv.find("content"); cv && cv->is_string()) c = "ok:" + cv->string.substr(0, 16);
                } catch (...) {
                }
            } else if (!msgs.count(c)) {
                msgs[c] = m;
            }
            counts[c]++;
            i++;
        }
        out += "{\"counts\":{";
        bool f2 = true;
        for (auto& [k, n] : counts) {
            if (!f2) out += ",";
            f2 = false;
            out += esc(k) + ":" + std::to_string(n);
        }
        out += "},\"msgs\":{";
        f2 = true;
        for (auto& [k, m] : msgs) {
            if (!f2) out += ",";
            f2 = false;
            out += esc(k) + ":" + esc(m);
        }
        out += "},\"iterations\":" + std::to_string(i) + "}";
    }
    try {
        g->close();
    } catch (...) {
    }
    std::cout << out << "]\n";
    return 0;
}
