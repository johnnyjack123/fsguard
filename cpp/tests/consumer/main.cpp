// Uses the library the way a dependent project would: only the public header.
#include <fsguard/fsguard.hpp>

#include <cstdio>
#include <filesystem>
#include <iostream>

int main() {
    namespace fs = std::filesystem;
    fsguard::Guard guard;
    fs::path dir = guard.enable_temp();
    guard.write(dir / "hello.txt", "hello");
    if (guard.read_text(dir / "hello.txt") != "hello") {
        std::cerr << "unexpected content\n";
        return 1;
    }
    try {
        guard.read(dir.parent_path() / "elsewhere.txt");
        std::cerr << "a path outside the roots was allowed\n";
        return 1;
    } catch (const fsguard::Error& e) {
        if (e.code() != fsguard::Code::outside_roots) {
            std::cerr << "unexpected code " << e.code_name() << "\n";
            return 1;
        }
    }
    guard.close();
    std::cout << "consumer: fsguard " << fsguard::version << " works\n";
    return 0;
}
