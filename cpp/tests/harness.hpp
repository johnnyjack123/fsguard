// A minimal test harness: TEST registers a function, CHECK records a failure and continues,
// REQUIRE stops the test. main() runs every test, or those whose name contains argv[1].
// SPDX-License-Identifier: MIT OR Apache-2.0
#pragma once

#include <fsguard/fsguard.hpp>

#include <cstring>
#include <exception>
#include <functional>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace harness {

struct Skip {
    std::string reason;
};

struct Abort {};

struct Test {
    const char* name;
    std::function<void()> fn;
};

inline std::vector<Test>& registry() {
    static std::vector<Test> tests;
    return tests;
}

inline int& failures() {
    static int n = 0;
    return n;
}

struct Registrar {
    Registrar(const char* name, std::function<void()> fn) { registry().push_back({name, std::move(fn)}); }
};

inline void report(const char* file, int line, const std::string& what) {
    ++failures();
    std::cout << "  " << file << ":" << line << ": " << what << "\n";
}

inline int run_all(int argc, char** argv) {
    const char* filter = argc > 1 ? argv[1] : nullptr;
    int passed = 0;
    int failed = 0;
    int skipped = 0;
    for (const auto& t : registry()) {
        if (filter != nullptr && std::strstr(t.name, filter) == nullptr) {
            continue;
        }
        int before = failures();
        try {
            t.fn();
        } catch (const Skip& s) {
            std::cout << "SKIP " << t.name << ": " << s.reason << "\n";
            ++skipped;
            continue;
        } catch (const Abort&) {
        } catch (const std::exception& e) {
            report(__FILE__, __LINE__, std::string("unexpected exception: ") + e.what());
        } catch (...) {
            report(__FILE__, __LINE__, "unexpected non-standard exception");
        }
        if (failures() == before) {
            ++passed;
        } else {
            std::cout << "FAIL " << t.name << "\n";
            ++failed;
        }
    }
    std::cout << "unit tests: " << passed << " passed, " << failed << " failed, " << skipped << " skipped\n";
    return failed == 0 ? 0 : 1;
}

template <typename F>
std::string error_code_of(F&& f) {
    try {
        f();
    } catch (const fsguard::Error& e) {
        return e.code_name();
    }
    return "no error";
}

} // namespace harness

#define HARNESS_CAT2(a, b) a##b
#define HARNESS_CAT(a, b) HARNESS_CAT2(a, b)

#define TEST(name)                                                                                   \
    static void name();                                                                              \
    static const harness::Registrar HARNESS_CAT(registrar_, name)(#name, name);                      \
    static void name()

#define CHECK(cond)                                                                                  \
    do {                                                                                             \
        if (!(cond)) {                                                                               \
            harness::report(__FILE__, __LINE__, "CHECK(" #cond ") failed");                          \
        }                                                                                            \
    } while (false)

#define REQUIRE(cond)                                                                                \
    do {                                                                                             \
        if (!(cond)) {                                                                               \
            harness::report(__FILE__, __LINE__, "REQUIRE(" #cond ") failed");                        \
            throw harness::Abort{};                                                                  \
        }                                                                                            \
    } while (false)

#define CHECK_EQ(a, b)                                                                               \
    do {                                                                                             \
        const auto& harness_a = (a);                                                                 \
        const auto& harness_b = (b);                                                                 \
        if (!(harness_a == harness_b)) {                                                             \
            std::ostringstream harness_os;                                                           \
            harness_os << "CHECK_EQ(" #a ", " #b ") failed: " << harness_a << " != " << harness_b;   \
            harness::report(__FILE__, __LINE__, harness_os.str());                                   \
        }                                                                                            \
    } while (false)

// Checks that the statement throws fsguard::Error with the given kebab-case code.
#define CHECK_CODE(stmt, code)                                                                       \
    do {                                                                                             \
        std::string harness_got = harness::error_code_of([&] { stmt; });                             \
        if (harness_got != (code)) {                                                                 \
            harness::report(__FILE__, __LINE__,                                                      \
                            std::string("expected error ") + (code) + " from " #stmt ", got " +      \
                                harness_got);                                                        \
        }                                                                                            \
    } while (false)

#define SKIP(reason) throw harness::Skip{reason}
