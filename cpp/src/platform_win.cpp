// Windows platform layer: every object is opened with FILE_FLAG_OPEN_REPARSE_POINT, the handle is
// verified with GetFinalPathNameByHandleW, and the operation acts through the handle (spec 8).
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

#include <algorithm>
#include <cstddef>
#include <cstring>

namespace fsguard::detail::plat {

namespace {

constexpr DWORD kShareAll = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
constexpr DWORD kNoFollow = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT;
constexpr DWORD kNameSurrogate = 0x20000000;
constexpr DWORD kReparseTagAfUnix = 0x80000023;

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

std::error_code win_ec(DWORD e) { return {static_cast<int>(e), std::system_category()}; }

Code map_win(DWORD e) {
    switch (e) {
    case ERROR_FILE_NOT_FOUND:
    case ERROR_PATH_NOT_FOUND:
    case ERROR_INVALID_DRIVE:
    case ERROR_BAD_NETPATH:
    case ERROR_BAD_NET_NAME:
        return Code::not_found;
    case ERROR_FILE_EXISTS:
    case ERROR_ALREADY_EXISTS:
        return Code::already_exists;
    case ERROR_DIRECTORY:
        return Code::not_a_directory;
    case ERROR_DIR_NOT_EMPTY:
        return Code::directory_not_empty;
    case ERROR_NOT_SAME_DEVICE:
        return Code::cross_device;
    default:
        return Code::io_error;
    }
}

[[noreturn]] void fail_win(DWORD e) { sys_fail(map_win(e), win_ec(e)); }
[[noreturn]] void fail_last() { fail_win(GetLastError()); }
[[noreturn]] void race(const char* what) { sys_fail(Code::race_detected, {}, what); }

bool not_found_like(DWORD e) {
    return map_win(e) == Code::not_found || e == ERROR_DIRECTORY || e == ERROR_INVALID_NAME;
}

bool unsupported_variant(DWORD e) {
    return e == ERROR_INVALID_PARAMETER || e == ERROR_NOT_SUPPORTED || e == ERROR_INVALID_FUNCTION;
}

// The \\?\ form, so that long paths and names Win32 would otherwise rewrite are passed through.
std::wstring verbatim(const NPath& p) {
    std::wstring s = p.str();
    if (s.compare(0, 4, L"\\\\?\\") == 0) {
        return s;
    }
    if (s.compare(0, 2, L"\\\\") == 0) {
        return L"\\\\?\\UNC\\" + s.substr(2);
    }
    return L"\\\\?\\" + s;
}

HANDLE open_raw(const NPath& p, DWORD access, DWORD disposition, DWORD flags = kNoFollow, DWORD share = kShareAll) {
    return CreateFileW(verbatim(p).c_str(), access, share, nullptr, disposition, flags, nullptr);
}

Owned create(const NPath& p, DWORD access, DWORD disposition) {
    HANDLE h = open_raw(p, access, disposition);
    if (h == INVALID_HANDLE_VALUE) {
        fail_last();
    }
    return Owned(h);
}

// The path the handle refers to, without the verbatim prefix of drive and UNC paths.
NPath final_path(HANDLE h) {
    std::wstring buf(512, L'\0');
    for (int attempt = 0; attempt < 4; ++attempt) {
        DWORD n = GetFinalPathNameByHandleW(h, buf.data(), static_cast<DWORD>(buf.size()), 0);
        if (n == 0) {
            fail_last();
        }
        if (n < buf.size()) {
            buf.resize(n);
            return parse_trusted(buf);
        }
        buf.assign(static_cast<std::size_t>(n) + 1, L'\0');
    }
    sys_fail(Code::io_error, {}, "GetFinalPathNameByHandleW kept growing");
}

void verify(HANDLE h, const NPath& expected) {
    if (!same_path(final_path(h), expected)) {
        race("the opened object is not at the checked path");
    }
}

std::int64_t ticks_to_ns(std::int64_t ticks) {
    // 100 ns ticks since 1601 to ns since 1970.
    return (ticks - 116444736000000000LL) * 100;
}

std::int64_t filetime_ns(FILETIME ft) {
    ULARGE_INTEGER u;
    u.LowPart = ft.dwLowDateTime;
    u.HighPart = ft.dwHighDateTime;
    return ticks_to_ns(static_cast<std::int64_t>(u.QuadPart));
}

// Every name-surrogate reparse point (symlink, junction, volume mount point, ...) is a link
// (spec 4.5 step 6); a Unix domain socket is a special file.
Kind kind_of(DWORD attrs, DWORD tag) {
    bool reparse = (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    if (reparse && (tag & kNameSurrogate) != 0) {
        return Kind::link;
    }
    if (reparse && tag == kReparseTagAfUnix) {
        return Kind::other;
    }
    if ((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        return Kind::dir;
    }
    return Kind::file;
}

Info info(HANDLE h) {
    BY_HANDLE_FILE_INFORMATION bh{};
    if (!GetFileInformationByHandle(h, &bh)) {
        fail_last();
    }
    DWORD tag = 0;
    if ((bh.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        FILE_ATTRIBUTE_TAG_INFO ti{};
        if (GetFileInformationByHandleEx(h, FileAttributeTagInfo, &ti, sizeof ti)) {
            tag = ti.ReparseTag;
        }
    }
    Info i;
    i.kind = kind_of(bh.dwFileAttributes, tag);
    i.size = i.kind == Kind::file ? (static_cast<std::uint64_t>(bh.nFileSizeHigh) << 32) | bh.nFileSizeLow : 0;
    i.nlink = bh.nNumberOfLinks;
    i.has_mtime = true;
    i.mtime_ns = filetime_ns(bh.ftLastWriteTime);
    i.readonly = (bh.dwFileAttributes & FILE_ATTRIBUTE_READONLY) != 0;
    return i;
}

// Volume serial number and file id (FileIdInfo, falling back to nFileIndex).
Id id_of(HANDLE h) {
    FILE_ID_INFO fi{};
    if (GetFileInformationByHandleEx(h, FileIdInfo, &fi, sizeof fi)) {
        Id id;
        id.vol = fi.VolumeSerialNumber;
        std::memcpy(&id.lo, fi.FileId.Identifier, 8);
        std::memcpy(&id.hi, fi.FileId.Identifier + 8, 8);
        return id;
    }
    BY_HANDLE_FILE_INFORMATION bh{};
    if (!GetFileInformationByHandle(h, &bh)) {
        fail_last();
    }
    Id id;
    id.vol = bh.dwVolumeSerialNumber;
    id.lo = (static_cast<std::uint64_t>(bh.nFileIndexHigh) << 32) | bh.nFileIndexLow;
    return id;
}

// Opens a directory without delete sharing and verifies it. While the handle is held nobody can
// rename or delete the directory, and NTFS also refuses to rename a directory above an open one,
// so creations and renames in it cannot be redirected by swapping it for a link mid-operation.
Owned pin_dir(const NPath& p) {
    HANDLE raw = open_raw(p, FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE, OPEN_EXISTING, kNoFollow,
                          FILE_SHARE_READ | FILE_SHARE_WRITE);
    if (raw == INVALID_HANDLE_VALUE) {
        fail_last();
    }
    Owned h(raw);
    verify(h.get(), p);
    Kind k = info(h.get()).kind;
    if (k == Kind::link) {
        race("a link appeared at the checked path");
    }
    if (k != Kind::dir) {
        sys_fail(Code::not_a_directory);
    }
    return h;
}

Owned pin_parent(const NPath& full) {
    if (full.comps.empty()) {
        sys_fail(Code::io_error, {}, "no parent directory");
    }
    return pin_dir(full.parent());
}

// Deletes the object behind the handle (POSIX semantics where the system supports them).
bool dispose(HANDLE h, DWORD& error) {
    for (DWORD flags : {kDispositionDelete | kDispositionPosix | kDispositionIgnoreReadonly,
                        kDispositionDelete | kDispositionPosix}) {
        DispositionInfoEx ex{flags};
        if (SetFileInformationByHandle(h, kFileDispositionInfoEx, &ex, sizeof ex)) {
            return true;
        }
        error = GetLastError();
        if (!unsupported_variant(error)) {
            return false;
        }
    }
    FILE_DISPOSITION_INFO legacy{TRUE};
    if (SetFileInformationByHandle(h, FileDispositionInfo, &legacy, sizeof legacy)) {
        return true;
    }
    error = GetLastError();
    return false;
}

void dispose_quietly(HANDLE h) noexcept {
    DWORD ignored = 0;
    dispose(h, ignored);
}

void dispose_or_fail(HANDLE h) {
    DWORD e = 0;
    if (!dispose(h, e)) {
        fail_win(e);
    }
}

void set_rename(HANDLE h, const NPath& target, bool replace) {
    std::wstring name = verbatim(target);
    const std::size_t name_bytes = name.size() * sizeof(wchar_t);
    const std::size_t total = sizeof(RenameInfo) + name_bytes;
    std::vector<std::uint64_t> buf((total + 7) / 8 + 1, 0);
    auto attempt = [&](FILE_INFO_BY_HANDLE_CLASS cls, DWORD flags) -> DWORD {
        std::fill(buf.begin(), buf.end(), 0);
        auto* ri = reinterpret_cast<RenameInfo*>(buf.data());
        ri->Flags = flags;
        ri->RootDirectory = nullptr;
        ri->FileNameLength = static_cast<DWORD>(name_bytes);
        std::memcpy(ri->FileName, name.data(), name_bytes);
        if (SetFileInformationByHandle(h, cls, ri, static_cast<DWORD>(total))) {
            return 0;
        }
        return GetLastError();
    };
    const DWORD replace_flag = replace ? kRenameReplace : 0;
    for (DWORD flags : {replace_flag | kRenamePosix, replace_flag}) {
        DWORD e = attempt(kFileRenameInfoEx, flags);
        if (e == 0) {
            return;
        }
        if (!unsupported_variant(e)) {
            fail_win(e);
        }
    }
    // FileRenameInfo: the first member is the BOOLEAN ReplaceIfExists.
    DWORD e = attempt(FileRenameInfo, replace ? 1 : 0);
    if (e != 0) {
        fail_win(e);
    }
}

void remove_path(const NPath& full, bool dir) {
    Owned h = create(full, DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE, OPEN_EXISTING);
    verify(h.get(), full);
    Kind k = info(h.get()).kind;
    if (dir && k != Kind::dir) {
        sys_fail(Code::not_a_directory);
    }
    if (!dir && k == Kind::dir) {
        sys_fail(Code::is_a_directory);
    }
    dispose_or_fail(h.get());
}

Entries enumerate(HANDLE h) {
    Entries out;
    std::vector<std::uint64_t> buf(8192);
    // The first query restarts the scan: a handle enumerated before would continue at its end.
    FILE_INFO_BY_HANDLE_CLASS cls = FileFullDirectoryRestartInfo;
    for (;;) {
        BOOL ok = GetFileInformationByHandleEx(h, cls, buf.data(), static_cast<DWORD>(buf.size() * 8));
        cls = FileFullDirectoryInfo;
        if (!ok) {
            DWORD e = GetLastError();
            if (e == ERROR_NO_MORE_FILES) {
                return out;
            }
            fail_win(e);
        }
        std::size_t off = 0;
        for (;;) {
            const auto* p =
                reinterpret_cast<const FILE_FULL_DIR_INFO*>(reinterpret_cast<const char*>(buf.data()) + off);
            std::wstring name(p->FileName, p->FileNameLength / sizeof(wchar_t));
            if (name != L"." && name != L"..") {
                DWORD tag = (p->FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ? p->EaSize : 0;
                Info i;
                i.kind = kind_of(p->FileAttributes, tag);
                i.size = i.kind == Kind::file ? static_cast<std::uint64_t>(p->EndOfFile.QuadPart) : 0;
                i.nlink = 1;
                i.has_mtime = true;
                i.mtime_ns = ticks_to_ns(p->LastWriteTime.QuadPart);
                i.readonly = (p->FileAttributes & FILE_ATTRIBUTE_READONLY) != 0;
                out.emplace_back(std::move(name), i);
            }
            if (p->NextEntryOffset == 0) {
                break;
            }
            off += p->NextEntryOffset;
        }
    }
}

Dir open_dir_path(const NPath& full) {
    Owned h = create(full, FILE_LIST_DIRECTORY | SYNCHRONIZE | FILE_READ_ATTRIBUTES, OPEN_EXISTING);
    verify(h.get(), full);
    Kind k = info(h.get()).kind;
    if (k == Kind::link) {
        race("a link appeared at the checked path");
    }
    if (k != Kind::dir) {
        sys_fail(Code::not_a_directory);
    }
    return Dir(std::move(h), full);
}

} // namespace

Handle invalid_handle() noexcept { return INVALID_HANDLE_VALUE; }

void close_handle(Handle h) noexcept {
    if (h != nullptr && h != INVALID_HANDLE_VALUE) {
        CloseHandle(h);
    }
}

std::optional<Id> identity(const NPath& p) {
    HANDLE raw = open_raw(p, FILE_READ_ATTRIBUTES | SYNCHRONIZE, OPEN_EXISTING);
    if (raw == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();
        if (not_found_like(e)) {
            return std::nullopt;
        }
        fail_win(e);
    }
    Owned h(raw);
    return id_of(h.get());
}

bool exists_follow(const NPath& p) {
    HANDLE raw = open_raw(p, 0, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS);
    if (raw == INVALID_HANDLE_VALUE) {
        return false;
    }
    CloseHandle(raw);
    return true;
}

Kind kind_follow(const NPath& p) {
    HANDLE raw = open_raw(p, FILE_READ_ATTRIBUTES | SYNCHRONIZE, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS);
    if (raw == INVALID_HANDLE_VALUE) {
        fail_last();
    }
    Owned h(raw);
    return info(h.get()).kind;
}

NPath canonicalize(const NPath& p) {
    // Like std::fs::canonicalize: no access rights, links followed.
    HANDLE raw = open_raw(p, 0, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS);
    if (raw == INVALID_HANDLE_VALUE) {
        fail_last();
    }
    Owned h(raw);
    return final_path(h.get());
}

std::optional<NString> stored_name(const NPath& dir, const NString& name) {
    WIN32_FIND_DATAW data{};
    HANDLE h = FindFirstFileExW(verbatim(dir.child(name)).c_str(), FindExInfoBasic, &data, FindExSearchNameMatch,
                                nullptr, 0);
    if (h == INVALID_HANDLE_VALUE) {
        return std::nullopt;
    }
    FindClose(h);
    return NString(data.cFileName);
}

std::optional<Info> lstat(const Loc& loc) {
    NPath full = loc.full();
    HANDLE raw = open_raw(full, FILE_READ_ATTRIBUTES | SYNCHRONIZE, OPEN_EXISTING);
    if (raw == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();
        if (not_found_like(e)) {
            return std::nullopt;
        }
        fail_win(e);
    }
    Owned h(raw);
    verify(h.get(), full);
    Info i = info(h.get());
    i.id = id_of(h.get());
    return i;
}

Opened open_file(const Loc& loc, const OpenSpec& spec) {
    NPath full = loc.full();
    DWORD access = 0;
    if (spec.read) {
        access |= GENERIC_READ;
    }
    if (spec.append) {
        access |= FILE_GENERIC_WRITE & ~static_cast<DWORD>(FILE_WRITE_DATA);
    } else if (spec.write) {
        access |= GENERIC_WRITE;
    }
    Owned pin;
    if (spec.in_place ? !spec.seen : spec.create != Create::no) {
        pin = pin_parent(full);
    }
    // Without delete sharing nobody can remove or rename the opened name while it is held: removing
    // a hard link right after the open would otherwise lower the link count read below to 1 while
    // the file keeps its name outside the root (spec 8). NTFS checks delete sharing per name, so
    // other names of the file stay removable; that only leaves the file with this name.
    DWORD share = spec.write || spec.append ? static_cast<DWORD>(FILE_SHARE_READ | FILE_SHARE_WRITE) : kShareAll;
    auto open = [&](DWORD disp) {
        DWORD extra = disp == CREATE_NEW ? static_cast<DWORD>(DELETE) : 0;
        return open_raw(full, access | extra, disp, kNoFollow, share);
    };
    Owned h;
    bool created = false;
    if (spec.in_place) {
        // The entry the decision saw, never one that appeared or replaced it since (spec 8).
        HANDLE raw = open(spec.seen ? OPEN_EXISTING : CREATE_NEW);
        if (raw == INVALID_HANDLE_VALUE) {
            DWORD e = GetLastError();
            // A file that is gone by now is not-found; nothing is created in its place.
            if (!spec.seen && map_win(e) == Code::already_exists) {
                race("an entry appeared at the checked path");
            }
            fail_win(e);
        }
        h = Owned(raw);
        created = !spec.seen;
    } else if (spec.create == Create::no) {
        HANDLE raw = open(OPEN_EXISTING);
        if (raw == INVALID_HANDLE_VALUE) {
            fail_last();
        }
        h = Owned(raw);
    } else {
        HANDLE raw = open(CREATE_NEW);
        if (raw == INVALID_HANDLE_VALUE) {
            fail_last();
        }
        h = Owned(raw);
        created = true;
    }
    try {
        verify(h.get(), full);
    } catch (const SysError&) {
        if (created) {
            dispose_quietly(h.get());
        }
        throw;
    }
    Info inf = info(h.get());
    if (inf.kind == Kind::link) {
        race("a link appeared at the checked path");
    }
    if (inf.kind == Kind::other) {
        sys_fail(Code::special_file, {}, "a FIFO, socket or device file");
    }
    if (spec.in_place && spec.seen) {
        if (inf.kind == Kind::file && inf.nlink > 1) {
            sys_fail(Code::hard_link, {}, "the file has another hard link");
        }
        inf.id = id_of(h.get());
        if (inf.id != *spec.seen) {
            race("the opened file is not the checked one");
        }
    }
    return Opened{std::move(h), inf, created};
}

void mkdir(const Loc& loc, unsigned) {
    NPath full = loc.full();
    Owned pin = pin_parent(full);
    if (!CreateDirectoryW(verbatim(full).c_str(), nullptr)) {
        fail_last();
    }
    Owned h = create(full, FILE_READ_ATTRIBUTES | DELETE | SYNCHRONIZE, OPEN_EXISTING);
    bool ok = false;
    try {
        verify(h.get(), full);
        ok = info(h.get()).kind == Kind::dir;
    } catch (const SysError&) {
    }
    if (!ok) {
        dispose_quietly(h.get());
        race("the new directory is not at the checked path");
    }
}

void remove(const Loc& loc, bool dir) { remove_path(loc.full(), dir); }

void rename(const Loc& src, const Loc& dst, bool replace) {
    NPath sf = src.full();
    NPath df = dst.full();
    Owned h = create(sf, DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE, OPEN_EXISTING);
    verify(h.get(), sf);
    Owned pin = pin_parent(df);
    set_rename(h.get(), df, replace);
    try {
        verify(h.get(), df);
    } catch (const SysError&) {
        race("the renamed object is not at the checked destination");
    }
}

Entries Dir::entries() const { return enumerate(h_.get()); }

Dir Dir::child(const NString& name) const { return open_dir_path(path_.child(name)); }

void Dir::remove(const NString& name, bool dir) const { remove_path(path_.child(name), dir); }

Opened Dir::open_read(const NString& name) const {
    Loc loc{path_, {name}, std::nullopt};
    OpenSpec spec;
    spec.read = true;
    return open_file(loc, spec);
}

// Volume mount points are links on Windows; there is no device to compare.
std::uint64_t Dir::dev() const { return 0; }

Dir open_dir(const Loc& loc) { return open_dir_path(loc.full()); }

Entries list(const Loc& loc) { return open_dir(loc).entries(); }

std::uint64_t write_atomic(const Loc& loc, const Reader& src, bool replace, bool fsync, Mode) {
    NPath full = loc.full();
    if (full.comps.empty()) {
        sys_fail(Code::io_error, {}, "no parent directory");
    }
    NPath dir = full.parent();
    Owned pin = pin_dir(dir);
    if (auto i = lstat(loc); i && i->kind == Kind::other) {
        sys_fail(Code::special_file, {}, "a FIFO, socket or device file");
    }
    for (int attempt = 0; attempt < 16; ++attempt) {
        NPath tmp = dir.child(temp_name(loc.name(), "tmp"));
        HANDLE raw = open_raw(tmp, GENERIC_WRITE | DELETE | SYNCHRONIZE, CREATE_NEW);
        if (raw == INVALID_HANDLE_VALUE) {
            DWORD e = GetLastError();
            if (map_win(e) == Code::already_exists) {
                continue;
            }
            fail_win(e);
        }
        Owned h(raw);
        try {
            verify(h.get(), tmp);
        } catch (const SysError&) {
            dispose_quietly(h.get());
            race("the temporary file is not at the checked path");
        }
        std::uint64_t total = 0;
        try {
            std::vector<char> buf(65536);
            for (;;) {
                std::size_t n = src(buf.data(), buf.size());
                if (n == 0) {
                    break;
                }
                write_handle(h.get(), buf.data(), n);
                total += n;
            }
            if (fsync) {
                sync_handle(h.get());
            }
            set_rename(h.get(), full, replace);
        } catch (...) {
            dispose_quietly(h.get());
            throw;
        }
        try {
            verify(h.get(), full);
        } catch (const SysError&) {
            race("the written file is not at the checked path");
        }
        return total;
    }
    sys_fail(Code::already_exists);
}

std::size_t read_handle(Handle h, void* buf, std::size_t n) {
    DWORD chunk = static_cast<DWORD>(n > (1u << 30) ? (1u << 30) : n);
    DWORD got = 0;
    if (!ReadFile(h, buf, chunk, &got, nullptr)) {
        DWORD e = GetLastError();
        if (e == ERROR_HANDLE_EOF || e == ERROR_BROKEN_PIPE) {
            return 0;
        }
        fail_win(e);
    }
    return got;
}

void write_handle(Handle h, const void* data, std::size_t n) {
    const auto* p = static_cast<const unsigned char*>(data);
    while (n > 0) {
        DWORD chunk = static_cast<DWORD>(n > (1u << 30) ? (1u << 30) : n);
        DWORD put = 0;
        if (!WriteFile(h, p, chunk, &put, nullptr)) {
            fail_last();
        }
        if (put == 0) {
            sys_fail(Code::io_error, {}, "WriteFile wrote nothing");
        }
        p += put;
        n -= put;
    }
}

void sync_handle(Handle h) {
    if (!FlushFileBuffers(h)) {
        DWORD e = GetLastError();
        // The null device and pipes cannot be flushed; that is not an error for a dry run.
        if (e != ERROR_INVALID_FUNCTION && e != ERROR_INVALID_HANDLE) {
            fail_win(e);
        }
    }
}

void truncate_handle(Handle h) {
    FILE_END_OF_FILE_INFO eof{};
    if (!SetFileInformationByHandle(h, FileEndOfFileInfo, &eof, sizeof eof)) {
        fail_last();
    }
}

void chmod_handle(Handle, std::uint32_t) {}

Handle null_device() {
    HANDLE h = CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                           OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        fail_last();
    }
    return h;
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
        buf.assign(static_cast<std::size_t>(n) + 1, L'\0');
        n = GetTempPathW(static_cast<DWORD>(buf.size()), buf.data());
    }
    buf.resize(n);
    while (buf.size() > 3 && (buf.back() == L'\\' || buf.back() == L'/')) {
        buf.pop_back();
    }
    return buf;
}

void create_dir_plain(const NPath& p) {
    if (!CreateDirectoryW(verbatim(p).c_str(), nullptr)) {
        fail_last();
    }
}

void create_private_dir(const NPath& p) { create_dir_plain(p); }

void remove_dir_plain(const NPath& p) noexcept { RemoveDirectoryW(verbatim(p).c_str()); }

std::optional<std::string> get_env(const std::string& name) {
    std::wstring w = from_utf8(name);
    SetLastError(0);
    DWORD n = GetEnvironmentVariableW(w.c_str(), nullptr, 0);
    if (n == 0) {
        if (GetLastError() == ERROR_ENVVAR_NOT_FOUND) {
            return std::nullopt;
        }
        return std::string();
    }
    std::wstring buf(n, L'\0');
    DWORD m = GetEnvironmentVariableW(w.c_str(), buf.data(), n);
    buf.resize(m);
    return to_utf8(buf);
}

} // namespace fsguard::detail::plat

#endif
