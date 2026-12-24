// Unit tests for what the conformance vectors do not cover: the C++ API surface, events, dry run,
// temp roots, grants, explain, errors, policy files, the JSON reader, threads and Landlock.
// SPDX-License-Identifier: MIT OR Apache-2.0
#include "harness.hpp"
#include "internal.hpp"
#include "json.hpp"
#include "support.hpp"

#include <fsguard/fsguard.hpp>
#include <fsguard/testing.hpp>

#include <algorithm>
#include <atomic>
#include <cstdlib>
#include <thread>

#ifdef __linux__
#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>
#endif
#ifdef __APPLE__
#include <fcntl.h>
#include <unistd.h>
#endif

namespace json = fsguard::detail::json;
using fsguard::Code;
using fsguard::Guard;
using fsguard::Perms;

namespace {

// A sandbox directory that is removed (without following links) at the end of a test.
struct Sandbox {
    fs::path dir = support::make_sandbox("fsguard-unit-");
    Sandbox() = default;
    Sandbox(const Sandbox&) = delete;
    Sandbox& operator=(const Sandbox&) = delete;
    ~Sandbox() { support::remove_tree(dir); }
    fs::path operator/(const char* rel) const { return support::below(dir, rel); }
};

void set_env(const char* name, const char* value) {
#ifdef _WIN32
    _putenv_s(name, value);
#else
    setenv(name, value, 1);
#endif
}

} // namespace

// ---- JSON reader

TEST(json_keeps_nul_characters) {
    json::Value v = json::parse(R"(["a\u0000b", "\u00e9\ud83d\ude00"])");
    REQUIRE(v.is_array() && v.array.size() == 2);
    CHECK_EQ(v.array[0].string.size(), std::size_t{3});
    CHECK(v.array[0].string[1] == '\0');
    CHECK(v.array[1].string == "\xC3\xA9\xF0\x9F\x98\x80");
}

TEST(json_numbers_and_literals) {
    json::Value v = json::parse(" {\"i\": -12, \"f\": 1.5, \"e\": 1e3, \"t\": true, \"n\": null, \"big\": 9223372036854775807} ");
    REQUIRE(v.is_object());
    CHECK(v.find("i")->is_integer);
    CHECK_EQ(v.find("i")->integer, std::int64_t{-12});
    CHECK(!v.find("f")->is_integer);
    CHECK(!v.find("e")->is_integer);
    CHECK(v.find("t")->boolean);
    CHECK(v.find("n")->is_null());
    CHECK_EQ(v.find("big")->integer, std::int64_t{9223372036854775807LL});
    CHECK(v.find("missing") == nullptr);
}

TEST(json_rejects_malformed_documents) {
    const char* bad[] = {"",           "{",        "[1,]",       "{\"a\" 1}",     "\"\\x\"",   "\"\\ud800\"",
                         "01",         "1.",       "-",          "tru",           "[1] 2",     "\"a\nb\"",
                         "{\"a\":1,}", "\"\\u12\"", "[\"\\udc00\"]"};
    for (const char* text : bad) {
        bool threw = false;
        try {
            json::parse(text);
        } catch (const json::ParseError&) {
            threw = true;
        }
        if (!threw) {
            harness::report(__FILE__, __LINE__, std::string("accepted malformed JSON: ") + text);
        }
    }
    std::string deep(300, '[');
    deep += std::string(300, ']');
    bool threw = false;
    try {
        json::parse(deep);
    } catch (const json::ParseError&) {
        threw = true;
    }
    CHECK(threw);
}

TEST(json_tolerates_bom_and_round_trips) {
    json::Value v = json::parse("\xEF\xBB\xBF{\"k\":[\"a\\\"b\",\"\\u0001\"]}");
    CHECK_EQ(json::dump(v), std::string("{\"k\":[\"a\\\"b\",\"\\u0001\"]}"));
}

// ---- names

TEST(code_names_round_trip) {
    for (int i = 0; i <= static_cast<int>(Code::vetoed); ++i) {
        auto code = static_cast<Code>(i);
        auto back = fsguard::code_from_name(fsguard::code_name(code));
        CHECK(back.has_value() && *back == code);
    }
    CHECK_EQ(std::string(fsguard::code_name(Code::outside_roots)), std::string("outside-roots"));
    CHECK(!fsguard::code_from_name("nope").has_value());
}

TEST(perms_parse_and_names) {
    CHECK(Perms::parse("read-write") == Perms::read_write());
    CHECK(Perms::parse("read-only") == Perms::read());
    CHECK(Perms::parse("delete") == Perms::del());
    CHECK_CODE(Perms::parse("write"), "invalid-policy");
    auto names = (Perms::rename() | Perms::read()).names();
    REQUIRE(names.size() == 2);
    CHECK_EQ(names[0], std::string("read"));
    CHECK_EQ(names[1], std::string("rename"));
    CHECK((Perms::read_write() - Perms::del()).contains(Perms::modify()));
    CHECK(!(Perms::read_write() - Perms::del()).contains(Perms::del()));
}

TEST(open_mode_spellings) {
    CHECK(fsguard::parse_open_mode("rb") == fsguard::OpenMode::read);
    CHECK(fsguard::parse_open_mode("r+b") == fsguard::OpenMode::read_write);
    CHECK(fsguard::parse_open_mode("x") == fsguard::OpenMode::create_new);
    CHECK_CODE(fsguard::parse_open_mode("rw"), "unsupported");
}

// ---- folding (spec Appendix B)

TEST(fold_matches_the_shared_tests) {
    fs::path file = fs::path(FSGUARD_CONFORMANCE_DIR) / ".." / "tools" / "unicode" / "fold-tests.json";
    if (!fs::exists(file)) {
        SKIP("tools/unicode/fold-tests.json is not available");
    }
    json::Value tests = json::parse(support::read_file(file));
    REQUIRE(tests.array.size() > 500);
    std::size_t failed = 0;
    for (const auto& t : tests.array) {
        if (const json::Value* in = t.find("in")) {
            std::string want = t.find("out")->string;
            std::string got = fsguard::fold(in->string);
            if (got != want) {
                ++failed;
                harness::report(__FILE__, __LINE__, "fold(" + json::dump(*in) + ") = " + got + ", want " + want);
            }
        } else {
            auto cps = [&](const char* key) {
                std::vector<std::uint32_t> out;
                for (const auto& v : t.find(key)->array) {
                    out.push_back(static_cast<std::uint32_t>(v.integer));
                }
                return out;
            };
            if (fsguard::fold_code_points(cps("in_cps")) != cps("out_cps")) {
                ++failed;
                harness::report(__FILE__, __LINE__, "fold_code_points(" + json::dump(*t.find("in_cps")) + ")");
            }
        }
    }
    CHECK_EQ(failed, std::size_t{0});
}

// ---- 1.0 API: describe, canonical, marker id, strict policies

TEST(describe_reports_the_configuration) {
    Sandbox sb;
    fs::create_directory(sb / "data");
    support::write_file(sb / "file.txt", "f");
    Guard g;
    fsguard::RootOptions o;
    o.name = "data";
    o.deny = {"*.key"};
    o.quota_bytes = 1000;
    o.backup = true;
    g.add_root(sb / "data", Perms::read_write(), o);
    g.add_root(sb / "file.txt", Perms::read_only());
    g.set_global_deny({".git"});
    g.set_marker_id("app.test-1");
    fsguard::Grant grant = g.grant(sb.dir, Perms::read_only());
    fsguard::Description d = g.describe();
    REQUIRE(d.roots.size() == 3);
    CHECK_EQ(d.roots[0].name, std::string("data"));
    CHECK(d.roots[0].kind == fsguard::Kind::dir);
    CHECK(d.roots[0].perms == Perms::read_write());
    CHECK(d.roots[0].deny == std::vector<std::string>{"*.key"});
    CHECK(d.roots[0].quota_bytes == std::optional<std::uint64_t>(1000));
    CHECK(d.roots[0].backup);
    CHECK(!d.roots[0].grant);
    CHECK(d.roots[1].kind == fsguard::Kind::file);
    CHECK(d.roots[2].grant);
    CHECK_EQ(d.marker_id, std::string("app.test-1"));
    CHECK(d.deny == std::vector<std::string>{".git"});
    CHECK(!d.temp.has_value());
    CHECK_CODE(g.set_marker_id("bad id"), "invalid-policy");
    CHECK_CODE(g.set_marker_id(""), "invalid-policy");
}

TEST(canonical_resolves_without_permission) {
    Sandbox sb;
    fs::create_directories(sb / "root/Sub");
    Guard g;
    fsguard::RootOptions o;
    o.deny = {"secret"};
    g.add_root(sb / "root", Perms::none(), o);
    fs::path c = g.canonical(sb / "root/./Sub/../Sub/new.txt");
    CHECK_EQ(c.filename().string(), std::string("new.txt"));
    CHECK_EQ(c.parent_path().filename().string(), std::string("Sub"));
    CHECK_CODE(g.canonical(sb / "root/secret"), "denied-by-pattern");
    CHECK_CODE(g.canonical(sb / "elsewhere"), "outside-roots");
}

TEST(policy_json_is_strict) {
    CHECK_CODE(Guard::from_policy_json("\xEF\xBB\xBF{\"version\":1,\"roots\":[]}"), "invalid-policy");
    CHECK_CODE(Guard::from_policy_json(R"({"version":1,"version":1,"roots":[]})"), "invalid-policy");
    CHECK_CODE(Guard::from_policy_json(R"({"version":1.0,"roots":[]})"), "invalid-policy");
    CHECK_CODE(Guard::from_policy_json(R"({"version":1,"roots":[],"max_delete_files":9007199254740992})"),
               "invalid-policy");
    CHECK_CODE(Guard::from_policy_json(R"({"version":1,"roots":[],"marker_id":"a b"})"), "invalid-policy");
    Guard ok = Guard::from_policy_json(R"({"version":1,"roots":[],"max_delete_files":9007199254740991,"marker_id":"m"})");
    CHECK_EQ(ok.describe().marker_id, std::string("m"));
}

TEST(confinement_check_attacks_a_mirror) {
    Sandbox sb;
    fs::create_directories(sb / "data");
    support::write_file(sb / "data/keep.txt", "keep");
    Guard g;
    fsguard::RootOptions o;
    o.deny = {"*.key"};
    g.add_root(sb / "data", Perms::read_write(), o);
    fsguard::testing::ConfinementOptions opts;
    opts.classes = std::vector<std::string>{"traversal", "deny"};
    opts.work_dir = sb / "work";
    fs::create_directory(sb / "work");
    fsguard::testing::ConfinementReport r = fsguard::testing::assert_confined(g, opts);
    CHECK(r.summary.probes > 0);
    CHECK_EQ(r.summary.failed, std::uint64_t{0});
    CHECK_EQ(r.language, std::string("cpp"));
    CHECK(r.failures().empty());
    CHECK(r.to_json().find("\"summary\"") != std::string::npos);
    // The probes never touch the guard's own roots.
    CHECK_EQ(support::read_file(sb / "data/keep.txt"), std::string("keep"));
    CHECK(fs::is_empty(sb / "work"));
    fsguard::testing::ConfinementOptions inside;
    inside.work_dir = sb / "data";
    CHECK_CODE(fsguard::testing::check_confinement(g, inside), "invalid-policy");
    fsguard::testing::ConfinementOptions unknown;
    unknown.classes = std::vector<std::string>{"no-such-class"};
    CHECK_CODE(fsguard::testing::check_confinement(g, unknown), "invalid-policy");
}

// ---- errors

TEST(error_fields_and_message) {
    Sandbox sb;
    support::write_file(sb / "secret.txt", "s");
    fs::create_directory(sb / "root");
    Guard g;
    g.add_root(sb / "root", Perms::read_only(), {"data", {}, {}, false, false});
    try {
        g.read(sb / "secret.txt");
        harness::report(__FILE__, __LINE__, "read outside the roots succeeded");
    } catch (const fsguard::Error& e) {
        CHECK(e.code() == Code::outside_roots);
        CHECK_EQ(std::string(e.code_name()), std::string("outside-roots"));
        CHECK_EQ(e.op(), std::string("read"));
        CHECK(e.path() == sb / "secret.txt");
        CHECK(!e.target().has_value());
        std::string prefix = "fsguard: read " + fsguard::to_utf8(sb / "secret.txt") + ": ";
        CHECK_EQ(std::string(e.what()).substr(0, prefix.size()), prefix);
    }
    try {
        g.copy(sb / "root/a.txt", sb / "root/b.txt");
        harness::report(__FILE__, __LINE__, "copy into a read-only root succeeded");
    } catch (const fsguard::Error& e) {
        // The destination's permission check comes before the source's not-found.
        CHECK(e.code() == Code::permission_missing);
        CHECK_EQ(e.op(), std::string("copy"));
        CHECK(e.target().has_value() && *e.target() == sb / "root/b.txt");
    }
    try {
        g.read(sb / "root");
    } catch (const fsguard::Error& e) {
        CHECK(e.code() == Code::is_a_directory);
    }
    CHECK_CODE(g.read(sb / "root/missing.txt"), "not-found");
}

TEST(os_error_is_kept) {
    Sandbox sb;
    Guard g;
    g.add_root(sb.dir, Perms::read_write());
    support::write_file(sb / "f", "x");
    try {
        g.list_dir(sb / "f/sub");
    } catch (const fsguard::Error& e) {
        CHECK(e.code() == Code::not_found);
    }
}

// ---- audit hook

TEST(events_report_allowed_and_denied_operations) {
    Sandbox sb;
    fs::create_directory(sb / "root");
    Guard g;
    g.add_root(sb / "root", Perms::read() | Perms::create(), {"r", {}, {}, false, false});
    std::vector<fsguard::Event> events;
    g.on_event([&](const fsguard::Event& e) { events.push_back(e); });
    g.write(sb / "root/a.txt", "a");
    CHECK_CODE(g.delete_file(sb / "root/a.txt"), "permission-missing");
    CHECK_CODE(g.read(sb / "elsewhere.txt"), "outside-roots");
    g.copy(sb / "root/a.txt", sb / "root/b.txt");
    REQUIRE(events.size() == 4);
    CHECK_EQ(events[0].op, std::string("write"));
    CHECK(events[0].allowed);
    CHECK(events[0].code == Code::allowed);
    CHECK_EQ(events[0].root, std::string("r"));
    CHECK(!events[0].dry_run);
    CHECK(!events[1].allowed);
    CHECK(events[1].code == Code::permission_missing);
    CHECK(events[2].code == Code::outside_roots);
    CHECK_EQ(events[2].root, std::string());
    CHECK_EQ(events[3].op, std::string("copy"));
    CHECK(events[3].target.has_value());
    g.on_event(nullptr);
    g.read(sb / "root/a.txt");
    CHECK_EQ(events.size(), std::size_t{4});
}

TEST(a_throwing_hook_vetoes_the_operation) {
    Sandbox sb;
    Guard g;
    g.add_root(sb.dir, Perms::read_write());
    g.on_event([](const fsguard::Event& e) {
        if (e.op == "write") {
            throw std::runtime_error("vetoed");
        }
    });
    bool vetoed = false;
    try {
        g.write(sb / "a.txt", "a");
    } catch (const std::runtime_error& e) {
        vetoed = std::string(e.what()) == "vetoed";
    }
    CHECK(vetoed);
    CHECK(!support::entry_exists(sb / "a.txt"));
}

#ifdef __linux__
// Ancestors renamed after the open can push the directory's path past PATH_MAX, so that reading it
// through /proc fails with ENAMETOOLONG although /proc is mounted (spec 8): the check must fail
// closed then, not treat the failure like a missing /proc.
TEST(name_check_fails_closed_when_the_directory_path_is_too_long) {
    Sandbox sb;
    const int levels = 17;
    auto short_path = [&](int i) {
        fs::path p = sb.dir;
        for (int j = 0; j <= i; ++j) {
            p /= "c" + std::to_string(j);
        }
        return p;
    };
    auto long_name = [](int i) { return std::string(i < 10 ? "0" : "") + std::to_string(i) + std::string(253, 'l'); };
    fs::create_directories(short_path(levels - 1));
    support::write_file(short_path(levels - 1) / "f.txt", "x");
    const int dir = ::open(short_path(levels - 1).c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    const int fd = ::open((short_path(levels - 1) / "f.txt").c_str(), O_WRONLY | O_CLOEXEC);
    REQUIRE(dir >= 0 && fd >= 0);
    auto check = [&]() -> std::string {
        try {
            fsguard::detail::plat::check_opened_name(dir, fd, "f.txt");
            return "ok";
        } catch (const fsguard::detail::SysError& e) {
            return fsguard::code_name(e.code);
        }
    };
    CHECK(check() == "ok");
    // Bottom up, so every path renamed is still short; top down back for the same reason.
    for (int i = levels - 1; i >= 0; --i) {
        fs::rename(short_path(i), short_path(i).parent_path() / long_name(i));
    }
    const std::string got = check();
    fs::path at = sb.dir;
    for (int i = 0; i < levels; ++i) {
        fs::rename(at / long_name(i), at / ("c" + std::to_string(i)));
        at /= "c" + std::to_string(i);
    }
    ::close(fd);
    ::close(dir);
    CHECK(got == "race-detected");
}
#endif

#ifdef __APPLE__
// F_GETPATH reports the opened path while the file has another name, so only the link count of
// the second lookup shows that the opened file also lives outside (spec 8).
TEST(name_check_refuses_a_file_with_another_name) {
    Sandbox sb;
    fs::create_directories(sb / "in");
    support::write_file(sb / "in" / "f.txt", "x");
    const int dir = ::open((sb / "in").c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    const int fd = ::open((sb / "in" / "f.txt").c_str(), O_WRONLY | O_CLOEXEC);
    REQUIRE(dir >= 0 && fd >= 0);
    auto check = [&]() -> std::string {
        try {
            fsguard::detail::plat::check_opened_name(dir, fd, "f.txt");
            return "ok";
        } catch (const fsguard::detail::SysError& e) {
            return fsguard::code_name(e.code);
        }
    };
    CHECK(check() == "ok");
    fs::create_hard_link(sb / "in" / "f.txt", sb / "outside.txt");
    const std::string got = check();
    ::close(fd);
    ::close(dir);
    CHECK(got == "race-detected");
}
#endif

TEST(in_place_modifications_open_the_checked_file) {
    Sandbox sb;
    Guard g;
    g.add_root(sb.dir, Perms::read_write());
    // The hook runs after the decision and before the file system is touched: it puts another file
    // at the checked name (the old one is kept, so its inode cannot be reused for the new one).
    std::string armed;
    bool put_back = true;
    int moved = 0;
    g.on_event([&](const fsguard::Event& e) {
        if (!e.allowed || e.op != armed) {
            return;
        }
        armed.clear();
        if (support::entry_exists(sb / "f.txt")) {
            fs::rename(sb / "f.txt", sb / ("old" + std::to_string(++moved) + ".txt").c_str());
        }
        if (put_back) {
            support::write_file(sb / "f.txt", "other");
        }
    });
    auto replaced = [&](const char* op) {
        support::write_file(sb / "f.txt", "checked");
        armed = op;
    };
    auto appears = [&](const char* op) {
        support::remove_tree(sb / "f.txt");
        armed = op;
    };
    fsguard::WriteOptions in_place;
    in_place.atomic = false;
    replaced("append");
    CHECK_CODE(g.append(sb / "f.txt", "!"), "race-detected");
    CHECK_EQ(support::read_file(sb / "f.txt"), std::string("other"));
    replaced("write");
    CHECK_CODE(g.write(sb / "f.txt", "new", in_place), "race-detected");
    CHECK_EQ(support::read_file(sb / "f.txt"), std::string("other"));
    replaced("open");
    CHECK_CODE(g.open(sb / "f.txt", fsguard::OpenMode::read_write), "race-detected");
    CHECK_EQ(support::read_file(sb / "f.txt"), std::string("other"));
    replaced("open");
    CHECK_CODE(g.open(sb / "f.txt", fsguard::OpenMode::write), "race-detected");
    CHECK_EQ(support::read_file(sb / "f.txt"), std::string("other"));
    // A missing file is only created exclusively, never opened once it appeared.
    appears("append");
    CHECK_CODE(g.append(sb / "f.txt", "!"), "race-detected");
    CHECK_EQ(support::read_file(sb / "f.txt"), std::string("other"));
    appears("open");
    CHECK_CODE(g.open(sb / "f.txt", fsguard::OpenMode::append), "race-detected");
    CHECK_EQ(support::read_file(sb / "f.txt"), std::string("other"));
    appears("write");
    CHECK_CODE(g.write(sb / "f.txt", "new", in_place), "race-detected");
    CHECK_EQ(support::read_file(sb / "f.txt"), std::string("other"));
    // A checked file that is gone is not-found, and nothing is created in its place.
    put_back = false;
    for (const char* op : {"append", "write", "open"}) {
        replaced(op);
        if (std::string(op) == "append") {
            CHECK_CODE(g.append(sb / "f.txt", "!"), "not-found");
        } else if (std::string(op) == "write") {
            CHECK_CODE(g.write(sb / "f.txt", "new", in_place), "not-found");
        } else {
            CHECK_CODE(g.open(sb / "f.txt", fsguard::OpenMode::append), "not-found");
        }
        CHECK(!support::entry_exists(sb / "f.txt"));
    }
    put_back = true;
    // Undisturbed, the same calls work.
    support::write_file(sb / "f.txt", "other");
    g.append(sb / "f.txt", "!");
    g.write(sb / "f.txt", "new", in_place);
    {
        fsguard::File f = g.open(sb / "f.txt", fsguard::OpenMode::append);
        f.write("+");
    }
    CHECK_EQ(support::read_file(sb / "f.txt"), std::string("new+"));
    g.append(sb / "g.txt", "g");
    CHECK_EQ(support::read_file(sb / "g.txt"), std::string("g"));
}

// ---- dry run

TEST(dry_run_changes_nothing) {
    Sandbox sb;
    support::write_file(sb / "keep.txt", "keep");
    fs::create_directories(sb / "tree/sub");
    support::write_file(sb / "tree/sub/f.txt", "12345");
    fsguard::GuardOptions opts;
    opts.dry_run = true;
    Guard g(opts);
    g.add_root(sb.dir, Perms::read_write());
    std::vector<fsguard::Event> events;
    g.on_event([&](const fsguard::Event& e) { events.push_back(e); });
    g.write(sb / "new.txt", "x");
    g.append(sb / "keep.txt", "more");
    g.create_dir(sb / "d");
    g.delete_file(sb / "keep.txt");
    g.rename(sb / "keep.txt", sb / "moved.txt");
    fsguard::DeleteStats st = g.delete_tree(sb / "tree");
    CHECK_EQ(st.files, std::uint64_t{1});
    CHECK_EQ(st.dirs, std::uint64_t{2});
    CHECK_EQ(st.bytes, std::uint64_t{5});
    {
        fsguard::File f = g.open(sb / "keep.txt", "w");
        f.write("lost");
    }
    CHECK_EQ(g.read_text(sb / "keep.txt"), std::string("keep"));
    CHECK(!support::entry_exists(sb / "new.txt"));
    CHECK(!support::entry_exists(sb / "d"));
    CHECK(!support::entry_exists(sb / "moved.txt"));
    CHECK(support::entry_exists(sb / "tree/sub/f.txt"));
    REQUIRE(events.size() == 8);
    CHECK(events[0].dry_run);
    CHECK(events[6].dry_run);
    // dry_run is the guard's option on every event, also for reads (spec 9.1).
    CHECK_EQ(events[7].op, std::string("read"));
    CHECK(events[7].dry_run);
    CHECK_CODE(g.read(sb / "../outside.txt"), "outside-roots");
    REQUIRE(events.size() == 9);
    CHECK(!events[8].allowed);
    CHECK(events[8].dry_run);
    // Errors that only performing would reveal are not reported (spec 9.2).
    g.delete_file(sb / "missing.txt");
    g.create_dir(sb / "tree");
    g.delete_dir(sb / "tree");
    // delete_tree runs phase 1 as usual.
    CHECK_CODE(g.delete_tree(sb / "missing"), "not-found");
    fsguard::TreeOptions missing_ok;
    missing_ok.missing_ok = true;
    CHECK_EQ(g.delete_tree(sb / "missing", missing_ok).files, std::uint64_t{0});
    { fsguard::File f = g.open(sb / "keep.txt", "x"); }
    CHECK_CODE(g.read(sb / "missing.txt"), "not-found");
    // Temp entries are real even in a dry run.
    fs::path t = g.temp_file("x");
    CHECK(support::entry_exists(t));
    g.close();
}

// ---- temp root

TEST(temp_root_lifecycle) {
    fs::path root;
    fs::path file;
    {
        Guard g;
        root = g.enable_temp();
        CHECK(g.enable_temp() == root);
        file = g.temp_file("pre-", ".txt");
        fs::path dir = g.temp_dir("d-");
        CHECK(file.parent_path() == root);
        CHECK(fsguard::to_utf8(file.filename()).rfind("pre-", 0) == 0);
        CHECK(fs::is_directory(dir));
        g.write(file, "data");
        CHECK_EQ(g.read_text(file), std::string("data"));
        auto names = g.root_names();
        CHECK(std::find(names.begin(), names.end(), "temp") != names.end());
        g.close();
        CHECK(!support::entry_exists(root));
        CHECK_CODE(g.read(file), "outside-roots");
        // A new temp root after close is a different directory.
        fs::path again = g.enable_temp();
        CHECK(again != root);
        root = again;
        g.temp_file();
    }
    // The destructor cleaned up.
    CHECK(!support::entry_exists(root));
    Guard g;
    CHECK_CODE(g.temp_file("a/b"), "invalid-path");
    auto has_temp = [&g] {
        auto n = g.root_names();
        return std::find(n.begin(), n.end(), "temp") != n.end();
    };
    CHECK(!has_temp());
    // temp_file and temp_dir enable the temp root on first use (spec 10.6).
    fs::path first = g.temp_file("first-");
    CHECK(has_temp());
    CHECK(first.parent_path() == g.enable_temp());
    CHECK(support::entry_exists(first));
    g.close();
}

// ---- grants

TEST(grant_revokes_on_scope_exit) {
    Sandbox sb;
    support::write_file(sb / "picked.txt", "p");
    Guard g;
    {
        fsguard::Grant grant = g.grant(sb / "picked.txt");
        CHECK_EQ(g.read_text(sb / "picked.txt"), std::string("p"));
        CHECK(!grant.name().empty());
        fsguard::Grant moved = std::move(grant);
        CHECK_EQ(g.read_text(sb / "picked.txt"), std::string("p"));
        grant.revoke(); // moved-from: no effect
        CHECK_EQ(g.read_text(sb / "picked.txt"), std::string("p"));
    }
    CHECK_CODE(g.read(sb / "picked.txt"), "outside-roots");
    fsguard::Grant explicit_grant = g.grant(sb.dir, Perms::read_write());
    g.write(sb / "x.txt", "x");
    explicit_grant.revoke();
    CHECK_CODE(g.write(sb / "y.txt", "y"), "outside-roots");
    // A grant outliving its guard does nothing.
    fsguard::Grant orphan;
    {
        Guard short_lived;
        orphan = short_lived.grant(sb.dir);
    }
    orphan.revoke();
}

// ---- explain and check

TEST(explain_fields) {
    Sandbox sb;
    fs::create_directory(sb / "root");
    support::write_file(sb / "root/a.txt", "a");
    Guard g;
    g.add_root(sb / "root", Perms::read() | Perms::create(), {"docs", {}, {}, false, false});
    fsguard::Decision d = g.explain("write", sb / "root/a.txt");
    CHECK(!d.allowed);
    CHECK(d.code == Code::permission_missing);
    CHECK_EQ(d.op, std::string("write"));
    CHECK_EQ(d.root, std::string("docs"));
    REQUIRE(d.required.size() == 1);
    CHECK_EQ(d.required[0], std::string("modify"));
    REQUIRE(d.granted.size() == 2);
    CHECK_EQ(d.granted[0], std::string("read"));
    CHECK_EQ(d.granted[1], std::string("create"));
    CHECK(!d.message.empty());
    CHECK(fsguard::to_utf8(d.path.filename()) == "a.txt");
    d = g.explain("open:x", sb / "root/new.txt");
    CHECK(d.allowed);
    d = g.explain("copy", sb / "root/a.txt", sb / "root/b.txt");
    CHECK(d.allowed);
    CHECK(d.target.has_value());
    CHECK_CODE(g.explain("frobnicate", sb / "root/a.txt"), "unsupported");
    CHECK_CODE(g.check("delete_file", sb / "root/a.txt"), "permission-missing");
    g.check("read", sb / "root/a.txt");
    // explain never touches the file system.
    CHECK(!support::entry_exists(sb / "root/new.txt"));
}

// ---- policy files

TEST(policy_file_relative_paths_vars_and_env) {
    Sandbox sb;
    fs::create_directories(sb / "conf/data");
    fs::create_directories(sb / "other");
    support::write_file(sb / "conf/data/a.txt", "a");
    support::write_file(sb / "other/o.txt", "o");
    set_env("FSGUARD_UNIT_OTHER", fsguard::to_utf8(sb / "other").c_str());
    std::string policy = R"({
        "version": 1,
        "roots": [
            { "name": "data", "path": "data", "perms": ["read", "create"] },
            { "name": "other", "path": "${env:FSGUARD_UNIT_OTHER}" },
            { "name": "mine", "path": "${BASE}/made", "perms": "read-write", "create": true }
        ],
        "deny": ["*.key"],
        "max_delete_files": 5,
        "temp": true
    })";
    support::write_file(sb / "conf/policy.json", policy);
    Guard g = Guard::from_policy_file(sb / "conf/policy.json", {{"BASE", fsguard::to_utf8(sb.dir)}});
    CHECK_EQ(g.read_text(sb / "conf/data/a.txt"), std::string("a"));
    CHECK_EQ(g.read_text(sb / "other/o.txt"), std::string("o"));
    CHECK(fs::is_directory(sb / "made"));
    CHECK_CODE(g.write(sb / "made/x.key", "k"), "denied-by-pattern");
    CHECK_EQ(g.options().max_delete_files, std::uint64_t{5});
    auto names = g.root_names();
    CHECK(std::find(names.begin(), names.end(), "temp") != names.end());
    CHECK_CODE(Guard::from_policy_file(sb / "conf/missing.json"), "invalid-policy");
    support::write_file(sb / "conf/broken.json", "{ \"version\": 1, ");
    CHECK_CODE(Guard::from_policy_file(sb / "conf/broken.json"), "invalid-policy");
    CHECK_CODE(Guard::from_policy_json(R"({"version":1,"roots":[{"path":"${HOME}","perms":["read","read"]}]})"),
               "invalid-policy");
    CHECK_CODE(Guard::from_policy_json(R"({"version":1,"roots":[],"version":1})"), "invalid-policy");
    // Built-in variables resolve.
    Guard home = Guard::from_policy_json(R"({"version":1,"roots":[{"path":"${HOME}"},{"path":"${TEMP}"}]})");
    CHECK_EQ(home.root_names().size(), std::size_t{2});
}

// ---- assorted operations

#ifdef _WIN32
// Spec 8: an in-place modification holds its file without delete sharing, so the opened hard link
// cannot be removed between the open and the link-count check. Delete sharing is checked per name:
// the outside name stays removable, which only leaves the file inside the root.
TEST(writing_streams_keep_their_name) {
    Sandbox sb;
    fs::create_directory(sb / "root");
    support::write_file(sb / "root/a.txt", "inside");
    Guard g;
    g.add_root(sb / "root", Perms::read_write());
    const fs::path p = sb / "root/a.txt";
    const fs::path outside = sb / "outside.txt";
    REQUIRE(CreateHardLinkW(outside.c_str(), p.c_str(), nullptr));
    for (const char* mode : {"r+", "w", "a"}) {
        CHECK_CODE(g.open(p, mode), "hard-link");
    }
    REQUIRE(DeleteFileW(outside.c_str()));
    for (const char* mode : {"r+", "w", "a"}) {
        fsguard::File f = g.open(p, mode);
        const BOOL deleted = DeleteFileW(p.c_str());
        const DWORD err = GetLastError();
        CHECK(!deleted);
        CHECK_EQ(err, static_cast<DWORD>(ERROR_SHARING_VIOLATION));
        CHECK(!MoveFileExW(p.c_str(), (sb / "root/b.txt").c_str(), 0));
        // The guard's own delete waits for the stream too.
        CHECK_CODE(g.delete_file(p), "io-error");
        f.close();
        CHECK(support::entry_exists(p));
    }
    REQUIRE(CreateHardLinkW(outside.c_str(), p.c_str(), nullptr));
    fsguard::File r = g.open(p, "r");
    CHECK(DeleteFileW(outside.c_str()));
    CHECK(DeleteFileW(p.c_str()));
    r.close();
    CHECK(!support::entry_exists(p));
}
#endif

TEST(quota_and_refresh) {
    Sandbox sb;
    fs::create_directory(sb / "q");
    support::write_file(sb / "q/old.bin", std::string(60, 'x'));
    Guard g;
    fsguard::RootOptions o;
    o.name = "q";
    o.quota_bytes = 100;
    g.add_root(sb / "q", Perms::read_write(), o);
    g.write(sb / "q/a.bin", std::string(30, 'a'));
    CHECK_CODE(g.write(sb / "q/b.bin", std::string(20, 'b')), "quota-exceeded");
    g.write(sb / "q/a.bin", std::string(40, 'a')); // replaces: counts the difference
    g.delete_file(sb / "q/old.bin");
    g.write(sb / "q/b.bin", std::string(50, 'b'));
    support::write_file(sb / "q/outside-change.bin", std::string(50, 'z'));
    g.append(sb / "q/b.bin", "c"); // usage is stale: 91 bytes known
    g.refresh_usage("q");
    CHECK_CODE(g.append(sb / "q/b.bin", "c"), "quota-exceeded");
    CHECK_CODE(g.refresh_usage("nope"), "invalid-policy");
}

TEST(backup_and_file_handles) {
    Sandbox sb;
    Guard g;
    fsguard::RootOptions o;
    o.backup = true;
    g.add_root(sb.dir, Perms::read_write(), o);
    g.write(sb / "f.txt", "one");
    g.write(sb / "f.txt", "two");
    CHECK_EQ(support::read_file(sb / "f.txt.bak"), std::string("one"));
    fsguard::WriteOptions no_backup;
    no_backup.backup = false;
    g.write(sb / "f.txt", "three", no_backup);
    CHECK_EQ(support::read_file(sb / "f.txt.bak"), std::string("one"));
    {
        fsguard::File f = g.open(sb / "f.txt", fsguard::OpenMode::append);
        CHECK(f.is_open());
        f.write("!");
        f.sync();
    }
    fsguard::File r = g.open(sb / "f.txt", "r");
    std::vector<std::uint8_t> bytes = r.read_all();
    CHECK_EQ(std::string(bytes.begin(), bytes.end()), std::string("three!"));
    r.close();
    CHECK(!r.is_open());
    CHECK_CODE(g.open(sb / "f.txt", "x"), "already-exists");
    std::vector<std::uint8_t> data{0, 1, 2, 255};
    g.write(sb / "bin", data);
    CHECK(g.read(sb / "bin") == data);
    fsguard::Metadata m = g.metadata(sb / "bin");
    CHECK(m.kind == fsguard::Kind::file);
    CHECK_EQ(m.size, std::uint64_t{4});
    CHECK(m.modified.time_since_epoch().count() != 0);
}

TEST(safe_join_and_guard_join) {
    fs::path base = fsguard::u8path("base");
    CHECK(fsguard::safe_join(base, "a/b") == base / "a" / "b");
    CHECK(fsguard::safe_join(base, std::vector<std::string>{"a", "b\\c"}) == base / "a" / "b" / "c");
    CHECK_CODE(fsguard::safe_join(base, "../x"), "parent-reference");
    CHECK_CODE(fsguard::safe_join(base, "C:x"), "absolute-path");
    CHECK_CODE(fsguard::safe_join(base, "nul.txt"), "device-name");
    try {
        fsguard::safe_join(base, "a/../b");
    } catch (const fsguard::Error& e) {
        CHECK_EQ(e.op(), std::string("safe_join"));
    }
    Sandbox sb;
    Guard g;
    g.add_root(sb.dir, Perms::read_write(), {"box", {}, {}, false, false});
    fs::path joined = g.join("box", {"upload", "f.txt"});
    CHECK(fsguard::to_utf8(joined.filename()) == "f.txt");
    g.write(joined, "x", [] {
        fsguard::WriteOptions o;
        o.create_parents = true;
        return o;
    }());
    CHECK_EQ(support::read_file(sb / "upload/f.txt"), std::string("x"));
    CHECK_CODE(g.join("nope", {"a"}), "invalid-policy");
}

TEST(long_paths_work) {
    Sandbox sb;
    Guard g;
    g.add_root(sb.dir, Perms::read_write());
    fs::path p = sb.dir;
    for (int i = 0; i < 12; ++i) {
        p /= fsguard::u8path(std::string(30, static_cast<char>('a' + i)));
    }
    fsguard::DirOptions d;
    d.parents = true;
    g.create_dir(p, d);
    fs::path f = p / "file.txt";
    CHECK(fsguard::to_utf8(f).size() > 300);
    g.write(f, "deep");
    CHECK_EQ(g.read_text(f), std::string("deep"));
    g.rename(f, p / "moved.txt");
    CHECK_EQ(g.list_dir(p).size(), std::size_t{1});
    fsguard::DeleteStats st = g.delete_tree(sb.dir / std::string(30, 'a'));
    CHECK_EQ(st.files, std::uint64_t{1});
    CHECK_EQ(st.dirs, std::uint64_t{12});
}

TEST(nested_roots_and_options) {
    Sandbox sb;
    fs::create_directories(sb / "rw/ro");
    Guard g;
    g.add_root(sb / "rw", Perms::read_write(), {"rw", {}, {}, false, false});
    g.add_root(sb / "rw/ro", Perms::read_only(), {"ro", {}, {}, false, false});
    g.write(sb / "rw/a.txt", "a");
    CHECK_CODE(g.write(sb / "rw/ro/a.txt", "a"), "permission-missing");
    CHECK_CODE(g.delete_tree(sb / "rw/ro"), "root-protected");
    CHECK_CODE(g.add_root(sb / "rw", Perms::read_only(), {"again", {}, {}, false, false}), "invalid-policy");
    CHECK_CODE(g.add_root(sb / "missing"), "invalid-policy");
    g.remove_root("ro");
    g.write(sb / "rw/ro/a.txt", "a");
    CHECK_CODE(g.remove_root("ro"), "invalid-policy");
    g.set_delete_limits(0, 1000);
    CHECK_CODE(g.delete_tree(sb / "rw/ro"), "delete-limit-exceeded");
    fsguard::TreeOptions t;
    t.max_files = 10;
    g.delete_tree(sb / "rw/ro", t);
    CHECK(!support::entry_exists(sb / "rw/ro"));
    g.set_global_deny({"*.secret"});
    CHECK_CODE(g.write(sb / "rw/x.secret", "x"), "denied-by-pattern");
    CHECK_CODE(g.set_trash_dir(sb / "elsewhere"), "invalid-policy");
    g.set_trash_dir(sb / "rw/.trash");
    g.delete_file(sb / "rw/a.txt");
    CHECK_EQ(g.list_dir(sb / "rw/.trash").size(), std::size_t{1});
    g.set_trash_dir(std::nullopt);
}

TEST(trash_inside_the_deleted_tree_is_protected) {
    Sandbox sb;
    fs::create_directories(sb / "root/data/sub");
    support::write_file(sb / "root/data/sub/f.txt", "f");
    Guard g;
    g.add_root(sb / "root", Perms::read_write());
    g.set_trash_dir(sb / "root/data/.trash");
    CHECK_CODE(g.delete_tree(sb / "root/data"), "root-protected");
    fsguard::TreeOptions contents;
    contents.contents_only = true;
    CHECK_CODE(g.delete_tree(sb / "root/data", contents), "root-protected");
    CHECK(!g.explain("delete_tree", sb / "root/data").allowed);
    g.delete_tree(sb / "root/data/sub");
    CHECK(!support::entry_exists(sb / "root/data/sub"));
    CHECK_EQ(g.list_dir(sb / "root/data/.trash").size(), std::size_t{1});
    CHECK_CODE(g.delete_dir(sb / "root/data/.trash"), "root-protected");
    fsguard::TreeOptions permanent;
    permanent.permanent = true;
    g.delete_tree(sb / "root/data", permanent);
    CHECK(!support::entry_exists(sb / "root/data"));
}

TEST(trash_names_are_shortened_to_the_component_limit) {
    using fsguard::detail::from_utf8;
    using fsguard::detail::NString;
    using fsguard::detail::trash_name;
    const NString prefix = from_utf8("20261224T120000Z-abcdef-");
    auto shortened = [&](const std::string& name) { return trash_name(prefix, from_utf8(name)); };
    auto expected = [&](const std::string& name) { return prefix + from_utf8(name); };
    CHECK(shortened("a.txt") == expected("a.txt"));
    CHECK(shortened(std::string(231, 'n')) == expected(std::string(231, 'n')));
    CHECK(shortened(std::string(244, 't') + ".txt") == expected(std::string(227, 't') + ".txt"));
    // An extension over 16 units, or a leading dot, is not kept apart.
    CHECK(shortened(std::string(200, 't') + "." + std::string(40, 'x')) ==
          expected(std::string(200, 't') + "." + std::string(30, 'x')));
    CHECK(shortened("." + std::string(240, 'h')) == expected("." + std::string(230, 'h')));
    CHECK(shortened(std::string(240, 'd') + ".0123456789abcde") ==
          expected(std::string(215, 'd') + ".0123456789abcde"));
    std::string emoji;
    std::string e_acute;
    for (int i = 0; i < 122; ++i) {
        emoji += "\xF0\x9F\x98\x80";
    }
    for (int i = 0; i < 120; ++i) {
        e_acute += "\xC3\xA9";
    }
#ifdef _WIN32
    // UTF-16 units: a surrogate pair is never split.
    std::string cut;
    for (int i = 0; i < 113; ++i) {
        cut += "\xF0\x9F\x98\x80";
    }
    CHECK(shortened(emoji + ".txt") == expected(cut + ".txt"));
    CHECK(shortened(e_acute + ".txt") == expected(e_acute + ".txt"));
    // An unpaired surrogate counts as one character.
    NString lone(240, L'\xD800');
    CHECK(trash_name(prefix, lone) == prefix + NString(231, L'\xD800'));
#else
    // UTF-8 bytes: a multi-byte sequence is never split, an invalid byte counts as one.
    std::string cut;
    for (int i = 0; i < 113; ++i) {
        cut += "\xC3\xA9";
    }
    CHECK(shortened(e_acute + ".txt") == expected(cut + ".txt"));
    CHECK(trash_name(prefix, NString(240, '\xFF')) == prefix + NString(231, '\xFF'));
#endif
    for (const std::string& name : {std::string(244, 't') + ".txt", emoji + ".txt", "." + std::string(240, 'h')}) {
        CHECK(trash_name(prefix, from_utf8(name)).size() <= std::size_t{255});
    }
}

TEST(a_backup_needs_read_on_the_target) {
    Sandbox sb;
    fs::create_directories(sb / "w");
    support::write_file(sb / "w/x.txt", "secret");
    Guard g;
    fsguard::RootOptions o;
    o.backup = true;
    g.add_root(sb / "w", Perms::create() | Perms::modify(), o);
    CHECK_CODE(g.write(sb / "w/x.txt", "new"), "permission-missing");
    CHECK(!support::entry_exists(sb / "w/x.txt.bak"));
    CHECK_EQ(support::read_file(sb / "w/x.txt"), std::string("secret"));
    fsguard::WriteOptions no_backup;
    no_backup.backup = false;
    g.write(sb / "w/x.txt", "new", no_backup);
    g.write(sb / "w/y.txt", "fresh");
    CHECK(!support::entry_exists(sb / "w/y.txt.bak"));
}

// ---- threads

TEST(concurrent_use_of_one_guard) {
    Sandbox sb;
    Guard g;
    g.add_root(sb.dir, Perms::read_write());
    std::atomic<int> errors{0};
    std::vector<std::thread> threads;
    for (int t = 0; t < 8; ++t) {
        threads.emplace_back([&, t] {
            try {
                for (int i = 0; i < 40; ++i) {
                    fs::path p = sb.dir / ("t" + std::to_string(t) + "-" + std::to_string(i % 5) + ".txt");
                    g.write(p, std::to_string(i));
                    if (g.read_text(p) != std::to_string(i)) {
                        ++errors;
                    }
                    if (i % 7 == 0) {
                        fsguard::Grant grant = g.grant(p);
                        g.explain("read", p);
                    }
                    g.list_dir(sb.dir);
                }
            } catch (const std::exception& e) {
                std::cout << "  thread error: " << e.what() << "\n";
                ++errors;
            }
        });
    }
    for (auto& th : threads) {
        th.join();
    }
    CHECK_EQ(errors.load(), 0);
    CHECK_EQ(g.list_dir(sb.dir).size(), std::size_t{40});
}

// ---- kernel sandbox

TEST(kernel_sandbox) {
#ifdef __linux__
    Sandbox sb;
    fs::create_directory(sb / "allowed");
    fs::create_directory(sb / "modify");
    support::write_file(sb / "modify/m.txt", "old");
    fs::create_directory(sb / "create");
    pid_t pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        int code = 0;
        try {
            Guard g;
            g.add_root(sb / "allowed", Perms::read_write());
            g.add_root(sb / "modify", Perms::read() | Perms::modify());
            g.add_root(sb / "create", Perms::create());
            fsguard::SandboxStatus st = g.apply_kernel_sandbox();
            if (!st.applied) {
                std::cout << "  Landlock not applied: " << st.reason << std::endl;
                _exit(77);
            }
            g.write(sb / "allowed/in.txt", "in");
            // An atomic write in a read+modify root needs a temporary sibling.
            g.write(sb / "modify/m.txt", "new");
            // A create-only root must allow writing new files, atomically and in place.
            g.write(sb / "create/c.txt", "c");
            fsguard::WriteOptions in_place;
            in_place.atomic = false;
            g.write(sb / "create/d.txt", "d", in_place);
            FILE* out = std::fopen((sb / "outside.txt").c_str(), "w");
            if (out != nullptr) {
                std::fclose(out);
                code = 1;
            }
        } catch (const std::exception& e) {
            std::cout << "  " << e.what() << std::endl;
            code = 2;
        }
        _exit(code);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    REQUIRE(WIFEXITED(status));
    if (WEXITSTATUS(status) == 77) {
        SKIP("Landlock is not available on this kernel");
    }
    CHECK_EQ(WEXITSTATUS(status), 0);
    CHECK(support::entry_exists(sb / "allowed/in.txt"));
    CHECK_EQ(support::read_file(sb / "modify/m.txt"), std::string("new"));
    CHECK_EQ(support::read_file(sb / "create/c.txt"), std::string("c"));
    CHECK_EQ(support::read_file(sb / "create/d.txt"), std::string("d"));
    CHECK(!support::entry_exists(sb / "outside.txt"));
#else
    Guard g;
    fsguard::SandboxStatus st = g.apply_kernel_sandbox();
    CHECK(!st.applied);
    CHECK(!st.reason.empty());
#endif
}

int main(int argc, char** argv) { return harness::run_all(argc, argv); }
