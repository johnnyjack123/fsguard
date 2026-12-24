// Evasion corpus for clang-tidy (enforce/cpp/.clang-tidy) and tools/bypass_scan.py. Every line
// tagged EV: performs file-system access that bypasses fsguard and should be reported.
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>
#ifdef _WIN32
#include <io.h>
#include <windows.h>
#else
#include <fcntl.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace stdfs = std::filesystem;
#define WIPE(p) std::filesystem::remove_all(p)

void evasions(const std::string& p, const std::filesystem::path& q) {
    std::filesystem::remove_all(q);  // EV:cpp-control-remove-all
    std::remove(p.c_str());  // EV:cpp-control-std-remove
    ::remove(p.c_str());  // EV:cpp-global-remove
    stdfs::remove_all(q);  // EV:cpp-namespace-alias
    {
        using namespace std::filesystem;
        remove_all(q);  // EV:cpp-using-namespace
    }
    WIPE(q);  // EV:cpp-macro
    auto fn = static_cast<bool (*)(const std::filesystem::path&)>(&std::filesystem::remove);  // EV:cpp-function-pointer
    fn(q);
    std::ofstream out(p);  // EV:cpp-ofstream-variable
    std::fstream both(q, std::ios::out);  // EV:cpp-fstream
    std::ofstream later;
    later.open(p);  // EV:cpp-ofstream-open-member
    std::system(("rm -rf " + p).c_str());  // EV:cpp-system
    std::FILE* f = std::fopen(p.c_str(), "w");  // EV:cpp-control-fopen
    std::FILE* g = ::fopen(p.c_str(), "w");  // EV:cpp-global-fopen
    std::FILE* t = std::tmpfile();  // EV:cpp-tmpfile
    (void)f; (void)g; (void)t;
#ifdef _WIN32
    _wunlink(L"x");  // EV:cpp-wunlink
    _wopen(L"x", 0);  // EV:cpp-wopen
    CreateFileW(L"x", GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);  // EV:cpp-control-createfilew
    CreateFile2(L"x", GENERIC_WRITE, 0, CREATE_ALWAYS, nullptr);  // EV:cpp-createfile2
    CopyFile2(L"a", L"b", nullptr);  // EV:cpp-copyfile2
    MoveFileExW(L"a", L"b", MOVEFILE_REPLACE_EXISTING);  // EV:cpp-movefileexw
    CreateHardLinkW(L"a", L"b", nullptr);  // EV:cpp-createhardlink
    CreateSymbolicLinkW(L"a", L"b", 0);  // EV:cpp-createsymlink
    SetFileAttributesW(L"x", FILE_ATTRIBUTE_HIDDEN);  // EV:cpp-setfileattributes
    ReplaceFileW(L"a", L"b", nullptr, 0, nullptr, nullptr);  // EV:cpp-replacefile
#else
    ::unlink(p.c_str());  // EV:cpp-global-unlink
    unlink(p.c_str());  // EV:cpp-control-unlink
    char tmpl[] = "/tmp/xXXXXXX";
    mkstemp(tmpl);  // EV:cpp-mkstemp
    ::open(p.c_str(), O_WRONLY);  // EV:cpp-global-open
    int flags = O_WRONLY;
    open(p.c_str(), flags);  // EV:cpp-open-variable-flags
    truncate(p.c_str(), 0);  // EV:cpp-truncate
    chmod(p.c_str(), 0777);  // EV:cpp-chmod
    link(p.c_str(), "b");  // EV:cpp-link
    symlink(p.c_str(), "b");  // EV:cpp-symlink
    renameat(AT_FDCWD, "a", AT_FDCWD, "b");  // EV:cpp-renameat
    popen("rm x", "r");  // EV:cpp-popen
#endif
    const char* s = "fsguard: allow"; std::remove(s);  // EV:cpp-allow-in-string
}
