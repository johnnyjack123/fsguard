// Deliberate bypasses for the enforcement tests. BYPASS marks lines tools/bypass_scan.py must flag,
// READ marks read-only access it flags unless --writes-only is given. Not meant to compile on every
// platform.
#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <vector>

namespace fs = std::filesystem;

void bypasses(const fs::path& p) {
    fs::remove_all(p);  // BYPASS
    std::filesystem::rename(p, p);  // BYPASS
    std::ofstream out(p);  // BYPASS
    std::FILE* f = std::fopen("x", "w");  // BYPASS
    remove("x");  // BYPASS
    fs::create_directories(p);  // BYPASS
#ifdef _WIN32
    DeleteFileW(L"x");  // BYPASS
#else
    unlink("x");  // BYPASS
#endif
}

bool reads(const fs::path& p) {
    std::ifstream in(p);  // READ
    return fs::exists(p);  // READ
}

void fine(std::vector<int>& v, const fs::path& p) {
    v.erase(std::remove(v.begin(), v.end(), 0), v.end());
    auto name = p.filename().string();
    // fs::remove_all(p) in a comment is not a call
    /* std::filesystem::remove(p) in a block comment either */
    const char* text = "remove(x) inside a string literal";
    (void)name;
    (void)text;
}

void allowed(const fs::path& p) {
    fs::remove(p);  // fsguard: allow(test fixture for the allow directive)
}
