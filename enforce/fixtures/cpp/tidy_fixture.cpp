// Compilable fixture for the optional clang-tidy config. TIDY marks lines clang-tidy must flag on
// every platform, WINDOWS and UNIX lines it must flag only there.
#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <fstream>  // TIDY
#include <string>
#include <vector>
#ifdef _WIN32
#include <io.h>
#include <windows.h>
#include <winternl.h>
#else
#include <dirent.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace fs = std::filesystem;

void bypasses(const fs::path& p) {
    std::filesystem::remove_all(p);  // TIDY
    std::filesystem::rename(p, p);  // TIDY
    std::FILE* f = std::fopen("x", "w");  // TIDY
    std::remove("x");  // TIDY
    if (f != nullptr) {
        std::fclose(f);
    }
    std::ofstream later;
    later.open(p);  // TIDY
    std::filebuf buffer;
    buffer.open(p, std::ios::out);  // TIDY
    std::FILE* t = std::tmpfile();  // TIDY
    (void)t;
    fs::copy_symlink(p, p);  // TIDY
    fs::current_path(p);  // TIDY
    fs::last_write_time(p, fs::file_time_type{});  // TIDY
    auto remove = static_cast<bool (*)(const fs::path&)>(&fs::remove);  // TIDY
    remove(p);
}

bool reads(const fs::path& p) {
    for (const auto& entry : fs::directory_iterator(p)) {  // TIDY
        (void)entry;
    }
    for (auto it = fs::recursive_directory_iterator(p); it != fs::recursive_directory_iterator(); ++it) {  // TIDY
    }
    return fs::exists(p) || fs::file_size(p) > 0 || fs::is_directory(p);  // TIDY
}

#ifdef _WIN32
void windows_bypasses() {
    _wunlink(L"x");  // WINDOWS
    _wopen(L"x", 0);  // WINDOWS
    std::FILE* f = nullptr;
    _wfopen_s(&f, L"x", L"w");  // WINDOWS
    CopyFile2(L"a", L"b", nullptr);  // WINDOWS
    CreateHardLinkW(L"a", L"b", nullptr);  // WINDOWS
    CreateSymbolicLinkW(L"a", L"b", 0);  // WINDOWS
    SetFileAttributesW(L"x", FILE_ATTRIBUTE_HIDDEN);  // WINDOWS
    SetFileInformationByHandle(nullptr, FileBasicInfo, nullptr, 0);  // WINDOWS
    MoveFileWithProgressW(L"a", L"b", nullptr, nullptr, 0);  // WINDOWS
    DeleteFileTransactedW(L"x", nullptr);  // WINDOWS
    NtCreateFile(nullptr, 0, nullptr, nullptr, nullptr, 0, 0, 0, 0, nullptr, 0);  // WINDOWS
    WIN32_FIND_DATAW data;
    FindFirstFileW(L"x", &data);  // WINDOWS
    DeleteFile(TEXT("x"));  // WINDOWS
}
#else
void posix_bypasses() {
    char name[] = "/tmp/xXXXXXX";
    mkstemp(name);  // UNIX
    mkdtemp(name);  // UNIX
    chmod("x", 0600);  // UNIX
    chown("x", 0, 0);  // UNIX
    renameat(AT_FDCWD, "a", AT_FDCWD, "b");  // UNIX
    linkat(AT_FDCWD, "a", AT_FDCWD, "b", 0);  // UNIX
    symlinkat("a", AT_FDCWD, "b");  // UNIX
    ::unlink("x");  // UNIX
    opendir("x");  // UNIX
}
#endif

std::string fine(std::vector<int>& v, const fs::path& p) {
    v.erase(std::remove(v.begin(), v.end(), 0), v.end());
    std::string parts;
    for (const auto& part : p) {
        parts += part.string();
    }
    return parts + p.filename().string() + p.lexically_normal().string();
}
