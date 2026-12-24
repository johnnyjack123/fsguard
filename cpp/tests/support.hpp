// Helpers shared by the test programs: sandboxes, plain file access, link creation and a cleanup
// that never follows links.
// SPDX-License-Identifier: MIT OR Apache-2.0
#pragma once

#include <fsguard/fsguard.hpp>

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <random>
#include <string>
#include <system_error>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <cstdlib>
#else
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace fs = std::filesystem;

namespace support {

inline std::string random_suffix() {
    static std::mt19937_64 rng{std::random_device{}()};
    static const char* hex = "0123456789abcdef";
    std::string s;
    for (int i = 0; i < 12; ++i) {
        s.push_back(hex[rng() & 15]);
    }
    return s;
}

// The system temp directory exactly as the OS reports it (not canonicalized), without a trailing
// separator.
inline fs::path system_temp() {
    std::string s = fsguard::to_utf8(fs::temp_directory_path());
    while (s.size() > 1 && (s.back() == '/' || s.back() == '\\')) {
#ifdef _WIN32
        if (s.size() == 3 && s[1] == ':') {
            break;
        }
#endif
        s.pop_back();
    }
    return fsguard::u8path(s);
}

inline fs::path make_sandbox(const std::string& prefix) {
    fs::path p = system_temp() / fsguard::u8path(prefix + random_suffix());
    fs::create_directory(p);
    return p;
}

// Joins a '/'-separated relative path below base.
inline fs::path below(const fs::path& base, const std::string& rel) {
    fs::path p = base;
    std::string part;
    for (char c : rel + "/") {
        if (c == '/') {
            if (!part.empty()) {
                p /= fsguard::u8path(part);
            }
            part.clear();
        } else {
            part.push_back(c);
        }
    }
    return p;
}

#ifdef _WIN32
inline std::wstring verbatim(const fs::path& p) {
    std::wstring s = fs::absolute(p).native();
    for (auto& c : s) {
        if (c == L'/') {
            c = L'\\';
        }
    }
    if (s.rfind(L"\\\\?\\", 0) == 0) {
        return s;
    }
    if (s.rfind(L"\\\\", 0) == 0) {
        return L"\\\\?\\UNC\\" + s.substr(2);
    }
    return L"\\\\?\\" + s;
}
#endif

// Plain file APIs on Windows reject paths over MAX_PATH unless the process is long-path aware;
// vectors with names near the 255-unit limit need the verbatim form. Elsewhere: unchanged.
inline fs::path long_path(const fs::path& p) {
#ifdef _WIN32
    if (p.native().size() >= 240) {
        return fs::path(verbatim(p));
    }
#endif
    return p;
}

inline void write_file(const fs::path& p, const std::string& content) {
    std::ofstream out(long_path(p), std::ios::binary | std::ios::trunc);
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
    if (!out) {
        throw std::runtime_error("cannot write " + fsguard::to_utf8(p));
    }
}

inline std::string read_file(const fs::path& p) {
    std::ifstream in(long_path(p), std::ios::binary);
    if (!in) {
        throw std::runtime_error("cannot read " + fsguard::to_utf8(p));
    }
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

// Whether a directory entry exists, without following a final link.
inline bool entry_exists(const fs::path& p) {
    std::error_code ec;
    return fs::exists(fs::symlink_status(long_path(p), ec));
}

// Removes a tree without following any link: links and junctions are removed as entries.
inline void remove_tree(const fs::path& p) {
#ifdef _WIN32
    std::wstring v = verbatim(p);
    DWORD attrs = GetFileAttributesW(v.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        return;
    }
    if ((attrs & FILE_ATTRIBUTE_READONLY) != 0) {
        SetFileAttributesW(v.c_str(), attrs & ~static_cast<DWORD>(FILE_ATTRIBUTE_READONLY));
    }
    if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        if ((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            RemoveDirectoryW(v.c_str());
        } else {
            DeleteFileW(v.c_str());
        }
        return;
    }
    if ((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        WIN32_FIND_DATAW fd;
        HANDLE h = FindFirstFileExW((v + L"\\*").c_str(), FindExInfoBasic, &fd, FindExSearchNameMatch, nullptr, 0);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                std::wstring name = fd.cFileName;
                if (name != L"." && name != L"..") {
                    remove_tree(fs::path(v + L"\\" + name));
                }
            } while (FindNextFileW(h, &fd));
            FindClose(h);
        }
        RemoveDirectoryW(v.c_str());
        return;
    }
    DeleteFileW(v.c_str());
#else
    struct stat st;
    if (::lstat(p.c_str(), &st) != 0) {
        return;
    }
    if (S_ISDIR(st.st_mode)) {
        // A vector may have taken away the owner's rights (chmod); lstat said this is no link.
        if ((st.st_mode & S_IRWXU) != S_IRWXU) {
            ::chmod(p.c_str(), static_cast<mode_t>((st.st_mode & 07777) | S_IRWXU));
        }
        std::error_code ec;
        for (fs::directory_iterator it(p, ec), end; !ec && it != end; it.increment(ec)) {
            remove_tree(it->path());
        }
        ::rmdir(p.c_str());
    } else {
        ::unlink(p.c_str());
    }
#endif
}

#ifdef _WIN32
inline bool make_junction(const fs::path& link, const fs::path& target) {
    std::wstring cmd = L"mklink /J \"" + link.native() + L"\" \"" + target.native() + L"\" >nul 2>nul";
    return _wsystem(cmd.c_str()) == 0 && entry_exists(link);
}
#endif

} // namespace support
