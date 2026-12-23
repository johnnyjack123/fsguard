// Compilable fixture for the optional clang-tidy config. TIDY marks lines clang-tidy must flag.
#include <cstdio>
#include <filesystem>

void bypasses(const std::filesystem::path& p) {
    std::filesystem::remove_all(p);  // TIDY
    std::filesystem::rename(p, p);  // TIDY
    std::FILE* f = std::fopen("x", "w");  // TIDY
    std::remove("x");  // TIDY
    if (f != nullptr) {
        std::fclose(f);
    }
}
