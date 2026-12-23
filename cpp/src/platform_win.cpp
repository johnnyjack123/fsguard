// Windows platform layer: every object is opened without following a final reparse point, the
// handle is verified with GetFinalPathNameByHandleW, and the operation acts through the handle.
// SPDX-License-Identifier: MIT OR Apache-2.0
#ifdef _WIN32

#include "internal.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <cstddef>
#include <cstring>
#include <filesystem>
#include <memory>

namespace fsguard::detail::plat {

namespace {

constexpr DWORD kShareAll = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
constexpr DWORD kNoFollow = FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS;

// Information classes and flags newer than some SDKs.
constexpr auto kFileDispositionInfoEx = static_cast<FILE_INFO_BY_HANDLE_CLASS>(21);
constexpr auto kFileRenameInfoEx = static_cast<FILE_INFO_BY_HANDLE_CLASS>(22);
constexpr DWORD kDispositionDelete = 0x1;
constexpr DWORD kDispositionPosix = 0x2;
constexpr DWORD kDispositionIgnoreReadonly = 0x10;
constexpr DWORD kRenameReplace = 0x1;
constexpr DWORD kRenamePosix = 0x2;

struct DispositionInfoEx {
    DWORD Flags;
};

// Same layout as FILE_RENAME_INFO, whose first member is a union of BOOLEAN and DWORD flags.
struct RenameInfo {
    DWORD Flags;
    HANDLE RootDirectory;
    DWORD FileNameLength;
    WCHAR FileName[1];
};

class Owned {
public:
    explicit Owned(HANDLE h = INVALID_HANDLE_VALUE) noexcept : h_(h) {}
    ~Owned() {
        if (valid()) {
            CloseHandle(h_);
        }
    }
    Owned(const Owned&) = delete;
    Owned& operator=(const Owned&) = delete;
    bool valid() const noexcept { return h_ != INVALID_HANDLE_VALUE && h_ != nullptr; }
    HANDLE get() const noexcept { return h_; }
    HANDLE release() noexcept {
        HANDLE h = h_;
        h_ = INVALID_HANDLE_VALUE;
        return h;
    }

private:
    HANDLE h_;
};

std::error_code win_ec(DWORD e) { return {static_cast<int>(e), std::system_category()}; }

bool is_missing_error(DWORD e) {
    switch (e) {
    case ERROR_FILE_NOT_FOUND:
    case ERROR_PATH_NOT_FOUND:
    case ERROR_BAD_NETPATH:
    case ERROR_BAD_NET_NAME:
    case ERROR_INVALID_DRIVE:
    case ERROR_NOT_READY:
    case ERROR_INVALID_NAME:
    case ERROR_DIRECTORY:
    case ERROR_BAD_PATHNAME:
        return true;
    default:
        return false;
    }
}

Code map_win(DWORD e) {
    switch (e) {
    case ERROR_FILE_NOT_FOUND:
    case ERROR_PATH_NOT_FOUND:
    case ERROR_BAD_NETPATH:
    case ERROR_BAD_NET_NAME:
    case ERROR_INVALID_DRIVE:
        return Code::not_found;
    case ERROR_FILE_EXISTS:
    case ERROR_ALREADY_EXISTS:
        return Code::already_exists;
    case ERROR_DIR_NOT_EMPTY:
        return Code::directory_not_empty;
    case ERROR_NOT_SAME_DEVICE:
        return Code::cross_device;
    case ERROR_DIRECTORY:
        return Code::not_a_directory;
    default:
        return Code::io_error;
    }
}

[[noreturn]] void fail_win(DWORD e) { fail(map_win(e), win_ec(e)); }
[[noreturn]] void fail_last() { fail_win(GetLastError()); }

// \\?\ form, so that long paths and names Win32 would otherwise rewrite are passed through.
std::wstring verbatim(const NPath& p) {
    std::wstring s;
    if (p.prefix.size() >= 2 && p.prefix[0] == L'\\' && p.prefix[1] == L'\\') {
        s = L"\\\\?\\UNC\\" + p.prefix.substr(2);
    } else {
        s = L"\\\\?\\" + p.prefix;
    }
    s.push_back(L'\\');
    for (std::size_t i = 0; i < p.comps.size(); ++i) {
        if (i != 0) {
            s.push_back(L'\\');
        }
        s += p.comps[i];
    }
    return s;
}

HANDLE open_raw(const NPath& p, DWORD access, DWORD disposition, DWORD flags, DWORD share = kShareAll) {
    return CreateFileW(verbatim(p).c_str(), access, share, nullptr, disposition, flags, nullptr);
}

NPath final_path(HANDLE h) {
    std::wstring buf(MAX_PATH + 16, L'\0');
    for (int attempt = 0; attempt < 3; ++attempt) {
        DWORD n = GetFinalPathNameByHandleW(h, buf.data(), static_cast<DWORD>(buf.size()),
                                            FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
        if (n == 0) {
            fail_last();
        }
        if (n < buf.size()) {
            buf.resize(n);
            return parse_trusted(buf);
        }
        buf.assign(static_cast<std::size_t>(n) + 1, L'\0');
    }
    fail(Code::io_error, {}, "GetFinalPathNameByHandleW kept growing");
}

void verify(HANDLE h, const NPath& expected) {
    if (!same_path(final_path(h), expected)) {
        fail(Code::race_detected, {}, "the opened object is not the checked path");
    }
}

std::int64_t filetime_ns(FILETIME ft) {
    ULARGE_INTEGER u;
    u.LowPart = ft.dwLowDateTime;
    u.HighPart = ft.dwHighDateTime;
    // 100 ns ticks since 1601 to ns since 1970.
    return (static_cast<std::int64_t>(u.QuadPart) - 116444736000000000LL) * 100;
}

Kind kind_from(DWORD attrs, DWORD tag) {
    if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 && IsReparseTagNameSurrogate(tag)) {
        return Kind::link;
    }
    if ((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        return Kind::dir;
    }
    if ((attrs & FILE_ATTRIBUTE_DEVICE) != 0) {
        return Kind::other;
    }
    return Kind::file;
}

EntryInfo info_from_handle(HANDLE h) {
    BY_HANDLE_FILE_INFORMATION bi;
    if (!GetFileInformationByHandle(h, &bi)) {
        fail_last();
    }
    DWORD tag = 0;
    if ((bi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        FILE_ATTRIBUTE_TAG_INFO ti;
        if (GetFileInformationByHandleEx(h, FileAttributeTagInfo, &ti, sizeof ti)) {
            tag = ti.ReparseTag;
        }
    }
    EntryInfo e;
    e.exists = true;
    e.kind = kind_from(bi.dwFileAttributes, tag);
    e.size = e.kind == Kind::file ? (static_cast<std::uint64_t>(bi.nFileSizeHigh) << 32) | bi.nFileSizeLow : 0;
    e.nlink = bi.nNumberOfLinks;
    e.mtime_ns = filetime_ns(bi.ftLastWriteTime);
    e.readonly = (bi.dwFileAttributes & FILE_ATTRIBUTE_READONLY) != 0;
    e.has_id = true;
    e.dev = bi.dwVolumeSerialNumber;
    e.ino = (static_cast<std::uint64_t>(bi.nFileIndexHigh) << 32) | bi.nFileIndexLow;
    return e;
}

EntryInfo info_from_find(const WIN32_FIND_DATAW& fd) {
    EntryInfo e;
    e.exists = true;
    DWORD tag = (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ? fd.dwReserved0 : 0;
    e.kind = kind_from(fd.dwFileAttributes, tag);
    e.size = e.kind == Kind::file ? (static_cast<std::uint64_t>(fd.nFileSizeHigh) << 32) | fd.nFileSizeLow : 0;
    e.mtime_ns = filetime_ns(fd.ftLastWriteTime);
    e.readonly = (fd.dwFileAttributes & FILE_ATTRIBUTE_READONLY) != 0;
    return e;
}

// Marks an open file for deletion; POSIX semantics remove the name immediately. Deleting
// ignores the read-only attribute (spec 6.4), like unlink ignores the mode on POSIX.
bool dispose(HANDLE h, DWORD& error) {
    auto unsupported = [](DWORD e) {
        return e == ERROR_INVALID_PARAMETER || e == ERROR_NOT_SUPPORTED || e == ERROR_INVALID_FUNCTION;
    };
    // Some file systems reject the read-only flag or the extended class altogether.
    for (DWORD flags : {kDispositionDelete | kDispositionPosix | kDispositionIgnoreReadonly,
                        kDispositionDelete | kDispositionPosix}) {
        DispositionInfoEx ex{flags};
        if (SetFileInformationByHandle(h, kFileDispositionInfoEx, &ex, sizeof ex)) {
            return true;
        }
        error = GetLastError();
        if (!unsupported(error)) {
            return false;
        }
    }
    FILE_DISPOSITION_INFO legacy{TRUE};
    if (SetFileInformationByHandle(h, FileDispositionInfo, &legacy, sizeof legacy)) {
        return true;
    }
    error = GetLastError();
    FILE_BASIC_INFO basic{};
    if (error != ERROR_ACCESS_DENIED || !GetFileInformationByHandleEx(h, FileBasicInfo, &basic, sizeof basic) ||
        (basic.FileAttributes & FILE_ATTRIBUTE_READONLY) == 0) {
        return false;
    }
    FILE_BASIC_INFO cleared = basic;
    cleared.FileAttributes &= ~static_cast<DWORD>(FILE_ATTRIBUTE_READONLY);
    if (cleared.FileAttributes == 0) {
        cleared.FileAttributes = FILE_ATTRIBUTE_NORMAL;
    }
    if (!SetFileInformationByHandle(h, FileBasicInfo, &cleared, sizeof cleared)) {
        return false;
    }
    if (SetFileInformationByHandle(h, FileDispositionInfo, &legacy, sizeof legacy)) {
        return true;
    }
    error = GetLastError();
    SetFileInformationByHandle(h, FileBasicInfo, &basic, sizeof basic);
    return false;
}

void dispose_or_fail(HANDLE h) {
    DWORD e = 0;
    if (!dispose(h, e)) {
        fail_win(e);
    }
}

} // namespace

bool exists_follow(const NPath& path) {
    Owned h(open_raw(path, FILE_READ_ATTRIBUTES, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS));
    if (h.valid()) {
        return true;
    }
    DWORD e = GetLastError();
    return !is_missing_error(e) && e != ERROR_CANT_RESOLVE_FILENAME;
}

NPath canonicalize(const NPath& existing) {
    Owned h(open_raw(existing, FILE_READ_ATTRIBUTES, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS));
    if (!h.valid()) {
        fail_last();
    }
    return final_path(h.get());
}

EntryInfo lstat_path(const NPath& path) {
    Owned h(open_raw(path, FILE_READ_ATTRIBUTES, OPEN_EXISTING, kNoFollow));
    if (h.valid()) {
        return info_from_handle(h.get());
    }
    DWORD e = GetLastError();
    if (is_missing_error(e)) {
        return {};
    }
    // Some entries refuse to be opened at all (locked system files); the directory listing
    // still knows them.
    WIN32_FIND_DATAW fd;
    HANDLE f = FindFirstFileExW(verbatim(path).c_str(), FindExInfoBasic, &fd, FindExSearchNameMatch, nullptr, 0);
    if (f == INVALID_HANDLE_VALUE) {
        DWORD e2 = GetLastError();
        if (is_missing_error(e2)) {
            return {};
        }
        fail_win(e);
    }
    FindClose(f);
    return info_from_find(fd);
}

std::optional<NString> on_disk_name(const NPath& path) {
    if (path.comps.empty()) {
        return std::nullopt;
    }
    WIN32_FIND_DATAW fd;
    HANDLE f = FindFirstFileExW(verbatim(path).c_str(), FindExInfoBasic, &fd, FindExSearchNameMatch, nullptr, 0);
    if (f == INVALID_HANDLE_VALUE) {
        return std::nullopt;
    }
    FindClose(f);
    return NString(fd.cFileName);
}

NString current_dir() {
    DWORD n = GetCurrentDirectoryW(0, nullptr);
    std::wstring buf(n, L'\0');
    DWORD m = GetCurrentDirectoryW(n, buf.data());
    buf.resize(m);
    return buf;
}

NString temp_dir() {
    std::wstring buf(MAX_PATH + 2, L'\0');
    DWORD n = GetTempPathW(static_cast<DWORD>(buf.size()), buf.data());
    if (n > buf.size()) {
        buf.assign(n + 1, L'\0');
        n = GetTempPathW(static_cast<DWORD>(buf.size()), buf.data());
    }
    buf.resize(n);
    while (buf.size() > 3 && (buf.back() == L'\\' || buf.back() == L'/')) {
        buf.pop_back();
    }
    return buf;
}

void create_directories_trusted(const NPath& path) {
    std::error_code ec;
    std::filesystem::create_directories(std::filesystem::path(verbatim(path)), ec);
    if (ec) {
        fail(Code::io_error, ec);
    }
}

void create_directory_trusted(const NPath& path) {
    if (!CreateDirectoryW(verbatim(path).c_str(), nullptr)) {
        fail_last();
    }
}

Handle open_file(const Loc& loc, const OpenReq& req, const EntryInfo* expect) {
    NPath full = loc.full();
    DWORD access = FILE_READ_ATTRIBUTES | SYNCHRONIZE;
    if (req.read) {
        access |= GENERIC_READ;
    }
    if (req.append) {
        access |= FILE_APPEND_DATA;
    } else if (req.write) {
        access |= GENERIC_WRITE;
    }
    // A missing file is created exclusively: the decision allowed creating, not replacing
    // something that appeared since.
    const bool created = req.excl || (req.create && (expect == nullptr || !expect->exists));
    if (created) {
        // Needed to remove the new file if verification fails.
        access |= DELETE;
    }
    HANDLE raw = open_raw(full, access, created ? CREATE_NEW : OPEN_EXISTING, kNoFollow);
    if (raw == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();
        if ((e == ERROR_FILE_EXISTS || e == ERROR_ALREADY_EXISTS) && created && !req.excl) {
            fail(Code::race_detected, win_ec(e), "the file appeared between check and open");
        }
        fail_win(e);
    }
    Owned h(raw);
    auto undo = [&] {
        if (created) {
            DWORD ignored = 0;
            dispose(h.get(), ignored);
        }
    };
    EntryInfo info = info_from_handle(h.get());
    if (info.kind == Kind::link) {
        undo();
        fail(Code::link_in_path);
    }
    try {
        verify(h.get(), full);
    } catch (...) {
        undo();
        throw;
    }
    if (info.kind == Kind::dir) {
        fail(Code::is_a_directory);
    }
    if (!created && expect != nullptr && expect->exists && expect->has_id &&
        (expect->dev != info.dev || expect->ino != info.ino)) {
        fail(Code::race_detected, {}, "the file changed between check and open");
    }
    if (req.trunc && !created) {
        FILE_END_OF_FILE_INFO eof{};
        if (!SetFileInformationByHandle(h.get(), FileEndOfFileInfo, &eof, sizeof eof)) {
            fail_last();
        }
    }
    return h.release();
}

Handle open_null_device() {
    HANDLE h = CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                           OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        fail_last();
    }
    return h;
}

void close_handle(Handle handle) noexcept {
    if (handle != nullptr && handle != INVALID_HANDLE_VALUE) {
        CloseHandle(handle);
    }
}

std::size_t read_handle(Handle handle, void* buffer, std::size_t size) {
    DWORD chunk = static_cast<DWORD>(size > (1u << 30) ? (1u << 30) : size);
    DWORD got = 0;
    if (!ReadFile(handle, buffer, chunk, &got, nullptr)) {
        DWORD e = GetLastError();
        if (e == ERROR_HANDLE_EOF || e == ERROR_BROKEN_PIPE) {
            return 0;
        }
        fail_win(e);
    }
    return got;
}

void write_handle(Handle handle, const void* data, std::size_t size) {
    const auto* p = static_cast<const unsigned char*>(data);
    while (size > 0) {
        DWORD chunk = static_cast<DWORD>(size > (1u << 30) ? (1u << 30) : size);
        DWORD put = 0;
        if (!WriteFile(handle, p, chunk, &put, nullptr)) {
            fail_last();
        }
        p += put;
        size -= put;
    }
}

void sync_handle(Handle handle) {
    if (!FlushFileBuffers(handle)) {
        DWORD e = GetLastError();
        // The null device and pipes cannot be flushed; that is not an error for a dry run.
        if (e != ERROR_INVALID_FUNCTION && e != ERROR_INVALID_HANDLE) {
            fail_win(e);
        }
    }
}

void unlink_entry(const Loc& loc) {
    NPath full = loc.full();
    Owned h(open_raw(full, DELETE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE, OPEN_EXISTING,
                     kNoFollow));
    if (!h.valid()) {
        fail_last();
    }
    EntryInfo info = info_from_handle(h.get());
    verify(h.get(), full);
    if (info.kind == Kind::dir) {
        fail(Code::is_a_directory);
    }
    dispose_or_fail(h.get());
}

void remove_dir(const Loc& loc) {
    NPath full = loc.full();
    Owned h(open_raw(full, DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE, OPEN_EXISTING, kNoFollow));
    if (!h.valid()) {
        fail_last();
    }
    EntryInfo info = info_from_handle(h.get());
    verify(h.get(), full);
    if (info.kind != Kind::dir) {
        fail(Code::not_a_directory);
    }
    dispose_or_fail(h.get());
}

void make_dir(const Loc& loc) {
    NPath full = loc.full();
    if (!CreateDirectoryW(verbatim(full).c_str(), nullptr)) {
        fail_last();
    }
    Owned h(open_raw(full, DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE, OPEN_EXISTING, kNoFollow));
    if (!h.valid()) {
        fail_last();
    }
    try {
        verify(h.get(), full);
    } catch (...) {
        DWORD ignored = 0;
        dispose(h.get(), ignored);
        throw;
    }
}

void rename_entry(const Loc& from, const Loc& to, bool replace) {
    NPath src = from.full();
    NPath dst = to.full();
    Owned h(open_raw(src, DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE, OPEN_EXISTING, kNoFollow,
                     FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE));
    if (!h.valid()) {
        fail_last();
    }
    verify(h.get(), src);
    std::wstring target = verbatim(dst);
    std::size_t bytes = offsetof(RenameInfo, FileName) + (target.size() + 1) * sizeof(wchar_t);
    std::unique_ptr<std::uint64_t[]> storage(new std::uint64_t[(bytes + 7) / 8]());
    auto* info = reinterpret_cast<RenameInfo*>(storage.get());
    info->Flags = (replace ? kRenameReplace : 0) | kRenamePosix;
    info->RootDirectory = nullptr;
    info->FileNameLength = static_cast<DWORD>(target.size() * sizeof(wchar_t));
    std::memcpy(info->FileName, target.c_str(), (target.size() + 1) * sizeof(wchar_t));
    if (!SetFileInformationByHandle(h.get(), kFileRenameInfoEx, info, static_cast<DWORD>(bytes))) {
        DWORD e = GetLastError();
        if (e != ERROR_INVALID_PARAMETER && e != ERROR_NOT_SUPPORTED && e != ERROR_INVALID_FUNCTION) {
            fail_win(e);
        }
        info->Flags = replace ? 1u : 0u;
        if (!SetFileInformationByHandle(h.get(), FileRenameInfo, info, static_cast<DWORD>(bytes))) {
            fail_last();
        }
    }
    // The handle follows the object, so its new name shows where it really went.
    verify(h.get(), dst);
}

EntryInfo stat_entry(const Loc& loc) {
    NPath full = loc.full();
    Owned h(open_raw(full, FILE_READ_ATTRIBUTES, OPEN_EXISTING, kNoFollow));
    if (!h.valid()) {
        DWORD e = GetLastError();
        if (is_missing_error(e)) {
            return {};
        }
        return lstat_path(full);
    }
    EntryInfo info = info_from_handle(h.get());
    verify(h.get(), full);
    return info;
}

std::vector<DirItem> list_entries(const Loc& loc) {
    NPath full = loc.full();
    Owned h(open_raw(full, FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE, OPEN_EXISTING, kNoFollow));
    if (!h.valid()) {
        fail_last();
    }
    EntryInfo self = info_from_handle(h.get());
    if (self.kind == Kind::link) {
        fail(Code::link_in_path);
    }
    if (self.kind != Kind::dir) {
        fail(Code::not_a_directory);
    }
    verify(h.get(), full);
    std::vector<DirItem> items;
    std::unique_ptr<std::uint64_t[]> buffer(new std::uint64_t[8192]);
    const DWORD size = 8192 * sizeof(std::uint64_t);
    FILE_INFO_BY_HANDLE_CLASS cls = FileFullDirectoryRestartInfo;
    for (;;) {
        if (!GetFileInformationByHandleEx(h.get(), cls, buffer.get(), size)) {
            DWORD e = GetLastError();
            if (e == ERROR_NO_MORE_FILES) {
                break;
            }
            fail_win(e);
        }
        cls = FileFullDirectoryInfo;
        auto* p = reinterpret_cast<const unsigned char*>(buffer.get());
        for (;;) {
            const auto* e = reinterpret_cast<const FILE_FULL_DIR_INFO*>(p);
            std::wstring name(e->FileName, e->FileNameLength / sizeof(wchar_t));
            if (name != L"." && name != L"..") {
                DirItem item;
                item.name = name;
                // For reparse points the EA size field carries the reparse tag.
                DWORD tag = (e->FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ? e->EaSize : 0;
                item.info.exists = true;
                item.info.kind = kind_from(e->FileAttributes, tag);
                item.info.size =
                    item.info.kind == Kind::file ? static_cast<std::uint64_t>(e->EndOfFile.QuadPart) : 0;
                FILETIME ft;
                ft.dwLowDateTime = static_cast<DWORD>(e->LastWriteTime.QuadPart & 0xFFFFFFFF);
                ft.dwHighDateTime = static_cast<DWORD>(static_cast<std::uint64_t>(e->LastWriteTime.QuadPart) >> 32);
                item.info.mtime_ns = filetime_ns(ft);
                item.info.readonly = (e->FileAttributes & FILE_ATTRIBUTE_READONLY) != 0;
                items.push_back(std::move(item));
            }
            if (e->NextEntryOffset == 0) {
                break;
            }
            p += e->NextEntryOffset;
        }
    }
    return items;
}

void sync_dir(const Loc&) noexcept {
    // NTFS journals directory changes; there is no directory fsync on Windows.
}

} // namespace fsguard::detail::plat

#endif // _WIN32
