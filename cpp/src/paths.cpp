// Path shapes, normalization, safe_join and deny patterns (spec sections 4.1, 4.2, 5 and 6.6).
// SPDX-License-Identifier: MIT OR Apache-2.0
#include "internal.hpp"

#include <algorithm>
#include <mutex>
#include <random>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace fsguard::detail {

[[noreturn]] void fail(Code code, std::error_code ec, std::string detail) {
    throw OsFailure{code, ec, std::move(detail)};
}

// ---------------------------------------------------------------------------------------------
// Encodings

void append_utf8(std::string& out, char32_t cp) {
    if (cp < 0x80) {
        out.push_back(static_cast<char>(cp));
    } else if (cp < 0x800) {
        out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp < 0x10000) {
        out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else {
        out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
}

std::u32string decode_utf8(std::string_view s) {
    std::u32string out;
    out.reserve(s.size());
    std::size_t i = 0;
    while (i < s.size()) {
        auto c = static_cast<unsigned char>(s[i]);
        char32_t cp = 0;
        std::size_t len = 0;
        if (c < 0x80) {
            cp = c;
            len = 1;
        } else if ((c & 0xE0) == 0xC0) {
            cp = c & 0x1F;
            len = 2;
        } else if ((c & 0xF0) == 0xE0) {
            cp = c & 0x0F;
            len = 3;
        } else if ((c & 0xF8) == 0xF0) {
            cp = c & 0x07;
            len = 4;
        }
        bool ok = len != 0 && i + len <= s.size();
        for (std::size_t k = 1; ok && k < len; ++k) {
            auto cc = static_cast<unsigned char>(s[i + k]);
            if ((cc & 0xC0) != 0x80) {
                ok = false;
            } else {
                cp = (cp << 6) | (cc & 0x3F);
            }
        }
        if (!ok) {
            // Undecodable bytes map to lone surrogates so that they stay distinct and never match ASCII.
            out.push_back(0xDC00 + c);
            ++i;
            continue;
        }
        out.push_back(cp);
        i += len;
    }
    return out;
}

#ifdef _WIN32

NString from_utf8(std::string_view utf8) {
    if (utf8.empty()) {
        return {};
    }
    int n = MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
    std::wstring out(static_cast<std::size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), out.data(), n);
    return out;
}

std::string to_utf8(const NString& native) {
    if (native.empty()) {
        return {};
    }
    int n = WideCharToMultiByte(CP_UTF8, 0, native.data(), static_cast<int>(native.size()), nullptr, 0, nullptr,
                                nullptr);
    std::string out(static_cast<std::size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, native.data(), static_cast<int>(native.size()), out.data(), n, nullptr,
                        nullptr);
    return out;
}

std::u32string decode(const NString& native) {
    std::u32string out;
    out.reserve(native.size());
    for (std::size_t i = 0; i < native.size(); ++i) {
        char32_t c = static_cast<char16_t>(native[i]);
        if (c >= 0xD800 && c <= 0xDBFF && i + 1 < native.size()) {
            char32_t low = static_cast<char16_t>(native[i + 1]);
            if (low >= 0xDC00 && low <= 0xDFFF) {
                out.push_back(0x10000 + ((c - 0xD800) << 10) + (low - 0xDC00));
                ++i;
                continue;
            }
        }
        out.push_back(c);
    }
    return out;
}

#else

NString from_utf8(std::string_view utf8) { return NString(utf8); }
std::string to_utf8(const NString& native) { return native; }
std::u32string decode(const NString& native) { return decode_utf8(native); }

#endif

NString native_literal(const char* ascii) {
    NString out;
    for (const char* p = ascii; *p != '\0'; ++p) {
        out.push_back(static_cast<NChar>(*p));
    }
    return out;
}

// ---------------------------------------------------------------------------------------------
// NPath and comparisons

NString NPath::str() const {
    NString out;
#ifdef _WIN32
    out = prefix;
    out.push_back(kSep);
    for (std::size_t i = 0; i < comps.size(); ++i) {
        if (i != 0) {
            out.push_back(kSep);
        }
        out += comps[i];
    }
#else
    if (comps.empty()) {
        return "/";
    }
    for (const auto& c : comps) {
        out.push_back(kSep);
        out += c;
    }
#endif
    return out;
}

NPath NPath::parent() const {
    NPath p = *this;
    if (!p.comps.empty()) {
        p.comps.pop_back();
    }
    return p;
}

NPath NPath::child(const NString& name) const {
    NPath p = *this;
    p.comps.push_back(name);
    return p;
}

bool name_equal(const NString& a, const NString& b) {
#ifdef _WIN32
    if (a.size() != b.size()) {
        return false;
    }
    if (a.empty()) {
        return true;
    }
    return CompareStringOrdinal(a.data(), static_cast<int>(a.size()), b.data(), static_cast<int>(b.size()), TRUE) ==
           CSTR_EQUAL;
#else
    return a == b;
#endif
}

bool same_path(const NPath& a, const NPath& b) {
    if (!name_equal(a.prefix, b.prefix) || a.comps.size() != b.comps.size()) {
        return false;
    }
    for (std::size_t i = 0; i < a.comps.size(); ++i) {
        if (!name_equal(a.comps[i], b.comps[i])) {
            return false;
        }
    }
    return true;
}

bool is_within(const NPath& outer, const NPath& inner) {
    if (!name_equal(outer.prefix, inner.prefix) || outer.comps.size() > inner.comps.size()) {
        return false;
    }
    for (std::size_t i = 0; i < outer.comps.size(); ++i) {
        if (!name_equal(outer.comps[i], inner.comps[i])) {
            return false;
        }
    }
    return true;
}

NPath Loc::full() const {
    NPath p = base;
    p.comps.insert(p.comps.end(), rel.begin(), rel.end());
    return p;
}

Loc Loc::child(const NString& name) const {
    Loc l = *this;
    l.rel.push_back(name);
    return l;
}

Loc Loc::sibling(const NString& name) const {
    Loc l = *this;
    if (!l.rel.empty()) {
        l.rel.back() = name;
    }
    return l;
}

Loc Loc::parent() const {
    Loc l = *this;
    if (!l.rel.empty()) {
        l.rel.pop_back();
    }
    return l;
}

// ---------------------------------------------------------------------------------------------
// Shape validation and normalization

namespace {

std::vector<NString> split_components(const NString& s, bool both_separators) {
    std::vector<NString> out;
    NString cur;
    for (NChar c : s) {
        bool sep = c == static_cast<NChar>('/') || (both_separators && c == static_cast<NChar>('\\'));
        if (sep) {
            if (!cur.empty()) {
                out.push_back(cur);
            }
            cur.clear();
        } else {
            cur.push_back(c);
        }
    }
    if (!cur.empty()) {
        out.push_back(cur);
    }
    return out;
}

bool is_dot(const NString& c) { return c.size() == 1 && c[0] == static_cast<NChar>('.'); }
bool is_dotdot(const NString& c) {
    return c.size() == 2 && c[0] == static_cast<NChar>('.') && c[1] == static_cast<NChar>('.');
}

std::vector<NString> normalize_components(const std::vector<NString>& comps) {
    std::vector<NString> out;
    for (const auto& c : comps) {
        if (c.empty() || is_dot(c)) {
            continue;
        }
        if (is_dotdot(c)) {
            if (!out.empty()) {
                out.pop_back();
            }
            continue;
        }
        out.push_back(c);
    }
    return out;
}

#ifdef _WIN32

bool ascii_alpha(wchar_t c) { return (c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z'); }

bool istarts_with(const std::wstring& s, std::wstring_view prefix) {
    if (s.size() < prefix.size()) {
        return false;
    }
    for (std::size_t i = 0; i < prefix.size(); ++i) {
        wchar_t a = s[i];
        wchar_t b = prefix[i];
        if (a >= L'a' && a <= L'z') {
            a = static_cast<wchar_t>(a - 32);
        }
        if (b >= L'a' && b <= L'z') {
            b = static_cast<wchar_t>(b - 32);
        }
        if (a != b) {
            return false;
        }
    }
    return true;
}

// Splits an absolute DOS path (after verbatim unwrapping) into prefix and rest; returns the
// shape error, or Code::allowed. `relative` is set when the path has no prefix at all.
Code split_prefix(const std::wstring& s, std::wstring& prefix, std::wstring& rest, bool& relative) {
    relative = false;
    if (s.size() >= 2 && ascii_alpha(s[0]) && s[1] == L':') {
        if (s.size() == 2 || s[2] != L'\\') {
            return Code::ambiguous_path;
        }
        prefix = s.substr(0, 2);
        rest = s.substr(3);
        return Code::allowed;
    }
    if (s.size() >= 2 && s[0] == L'\\' && s[1] == L'\\') {
        std::wstring tail = s.substr(2);
        std::size_t a = tail.find(L'\\');
        std::wstring server = tail.substr(0, a);
        if (server.empty() || a == std::wstring::npos) {
            return Code::invalid_path;
        }
        std::wstring after = tail.substr(a + 1);
        std::size_t b = after.find(L'\\');
        std::wstring share = after.substr(0, b);
        if (share.empty()) {
            return Code::invalid_path;
        }
        prefix = L"\\\\" + server + L"\\" + share;
        rest = b == std::wstring::npos ? std::wstring() : after.substr(b + 1);
        return Code::allowed;
    }
    if (!s.empty() && s[0] == L'\\') {
        return Code::ambiguous_path;
    }
    relative = true;
    rest = s;
    return Code::allowed;
}

// Unwraps \\?\ forms; returns the device-namespace error for anything else in that namespace.
Code unwrap_namespaces(std::wstring& s) {
    if (istarts_with(s, L"\\\\.\\") || s == L"\\\\." || istarts_with(s, L"\\??\\")) {
        return Code::device_namespace;
    }
    if (istarts_with(s, L"\\\\?\\")) {
        std::wstring rest = s.substr(4);
        if (istarts_with(rest, L"GLOBALROOT")) {
            return Code::device_namespace;
        }
        if (rest.size() >= 3 && ascii_alpha(rest[0]) && rest[1] == L':' && rest[2] == L'\\') {
            s = rest;
            return Code::allowed;
        }
        if (istarts_with(rest, L"UNC\\")) {
            s = L"\\\\" + rest.substr(4);
            return Code::allowed;
        }
        return Code::device_namespace;
    }
    return Code::allowed;
}

#endif

} // namespace

NPath parse_trusted(const NString& raw) {
    NPath p;
#ifdef _WIN32
    std::wstring s = raw;
    std::replace(s.begin(), s.end(), L'/', L'\\');
    if (istarts_with(s, L"\\\\?\\UNC\\")) {
        s = L"\\\\" + s.substr(8);
    } else if (istarts_with(s, L"\\\\?\\")) {
        s = s.substr(4);
    }
    std::wstring rest;
    bool relative = false;
    if (split_prefix(s, p.prefix, rest, relative) != Code::allowed || relative) {
        p.prefix.clear();
        rest = s;
    }
    p.comps = normalize_components(split_components(rest, true));
#else
    p.comps = normalize_components(split_components(raw, false));
#endif
    return p;
}

Normalized normalize_input(const NString& raw) {
    Normalized out;
    if (raw.empty() || raw.find(static_cast<NChar>(0)) != NString::npos) {
        out.code = Code::invalid_path;
        return out;
    }
#ifdef _WIN32
    std::wstring s = raw;
    std::replace(s.begin(), s.end(), L'/', L'\\');
    if (Code c = unwrap_namespaces(s); c != Code::allowed) {
        out.code = c;
        return out;
    }
    std::wstring prefix;
    std::wstring rest;
    bool relative = false;
    if (Code c = split_prefix(s, prefix, rest, relative); c != Code::allowed) {
        out.code = c;
        return out;
    }
    std::vector<NString> given = split_components(rest, true);
    for (const auto& comp : given) {
        if (is_dot(comp) || is_dotdot(comp)) {
            continue;
        }
        if (Code c = check_component(decode(comp)); c != Code::allowed) {
            out.code = c;
            return out;
        }
    }
    std::vector<NString> all;
    if (relative) {
        NPath cwd = parse_trusted(plat::current_dir());
        out.path.prefix = cwd.prefix;
        all = cwd.comps;
    } else {
        out.path.prefix = prefix;
    }
    all.insert(all.end(), given.begin(), given.end());
    out.path.comps = normalize_components(all);
#else
    std::vector<NString> all;
    if (raw[0] != '/') {
        all = parse_trusted(plat::current_dir()).comps;
    }
    std::vector<NString> given = split_components(raw, false);
    all.insert(all.end(), given.begin(), given.end());
    out.path.comps = normalize_components(all);
#endif
    return out;
}

Code check_component(const std::u32string& comp) {
    for (char32_t c : comp) {
        if (c < 0x20 || c == U'<' || c == U'>' || c == U'"' || c == U'|' || c == U'?' || c == U'*') {
            return Code::invalid_path;
        }
    }
    if (comp.find(U':') != std::u32string::npos) {
        return Code::alternate_data_stream;
    }
    if (!comp.empty() && (comp.back() == U'.' || comp.back() == U' ')) {
        return Code::trailing_dot_or_space;
    }
    std::u32string base = comp.substr(0, comp.find(U'.'));
    while (!base.empty() && base.back() == U' ') {
        base.pop_back();
    }
    for (auto& c : base) {
        if (c >= U'a' && c <= U'z') {
            c = c - U'a' + U'A';
        }
    }
    static const char32_t* const fixed[] = {U"CON", U"PRN", U"AUX", U"NUL", U"CONIN$", U"CONOUT$"};
    for (const char32_t* name : fixed) {
        if (base == name) {
            return Code::device_name;
        }
    }
    if (base.size() == 4 && (base.compare(0, 3, U"COM") == 0 || base.compare(0, 3, U"LPT") == 0)) {
        char32_t d = base[3];
        if ((d >= U'0' && d <= U'9') || d == 0x00B9 || d == 0x00B2 || d == 0x00B3) {
            return Code::device_name;
        }
    }
    return Code::allowed;
}

// ---------------------------------------------------------------------------------------------
// Deny patterns

namespace {

char32_t fold_char(char32_t c) {
    if (c >= U'A' && c <= U'Z') {
        return c + 32;
    }
    if (c < 0xC0) {
        return c;
    }
    // Latin-1 supplement, Latin Extended-A, Greek and Cyrillic: the scripts file names are most
    // likely written in. Everything else compares exactly, which can only deny less, not more.
    if ((c >= 0xC0 && c <= 0xDE && c != 0xD7)) {
        return c + 32;
    }
    if (c >= 0x100 && c <= 0x17F) {
        if (c == 0x130 || c == 0x131 || c == 0x138 || c == 0x149 || c == 0x17F) {
            return c;
        }
        if ((c >= 0x139 && c <= 0x148) || (c >= 0x179 && c <= 0x17E)) {
            return (c % 2 == 1) ? c + 1 : c;
        }
        if (c == 0x178) {
            return 0xFF;
        }
        return (c % 2 == 0) ? c + 1 : c;
    }
    if (c >= 0x391 && c <= 0x3AB && c != 0x3A2) {
        return c + 32;
    }
    if (c >= 0x410 && c <= 0x42F) {
        return c + 32;
    }
    if (c >= 0x400 && c <= 0x40F) {
        return c + 80;
    }
    return c;
}

bool glob_segment(const std::u32string& pat, const std::u32string& text) {
    std::size_t p = 0;
    std::size_t t = 0;
    std::size_t star = std::u32string::npos;
    std::size_t mark = 0;
    while (t < text.size()) {
        if (p < pat.size() && (pat[p] == U'?' || pat[p] == text[t])) {
            ++p;
            ++t;
        } else if (p < pat.size() && pat[p] == U'*') {
            star = p++;
            mark = t;
        } else if (star != std::u32string::npos) {
            p = star + 1;
            t = ++mark;
        } else {
            return false;
        }
    }
    while (p < pat.size() && pat[p] == U'*') {
        ++p;
    }
    return p == pat.size();
}

bool match_prefix(const std::vector<std::u32string>& segs, std::size_t si, const std::vector<std::u32string>& comps,
                  std::size_t ci) {
    if (si == segs.size()) {
        return ci >= 1;
    }
    if (segs[si] == U"**") {
        if (match_prefix(segs, si + 1, comps, ci)) {
            return true;
        }
        return ci < comps.size() && match_prefix(segs, si, comps, ci + 1);
    }
    return ci < comps.size() && glob_segment(segs[si], comps[ci]) && match_prefix(segs, si + 1, comps, ci + 1);
}

} // namespace

std::u32string fold(std::u32string s) {
    for (auto& c : s) {
        c = fold_char(c);
    }
    return s;
}

Pattern compile_pattern(std::string_view utf8) {
    Pattern p;
    p.source = std::string(utf8);
    std::u32string u = fold(decode_utf8(utf8));
    bool leading = !u.empty() && (u[0] == U'/' || u[0] == U'\\');
    std::u32string cur;
    for (char32_t c : u) {
        if (c == U'/' || c == U'\\') {
            if (!cur.empty()) {
                p.segs.push_back(cur);
            }
            cur.clear();
        } else {
            cur.push_back(c);
        }
    }
    if (!cur.empty()) {
        p.segs.push_back(cur);
    }
    p.anchored = leading || p.segs.size() > 1;
    return p;
}

bool pattern_matches(const Pattern& pattern, const std::vector<std::u32string>& rel) {
    if (pattern.segs.empty() || rel.empty()) {
        return false;
    }
    if (!pattern.anchored) {
        for (const auto& comp : rel) {
            if (glob_segment(pattern.segs[0], comp)) {
                return true;
            }
        }
        return false;
    }
    return match_prefix(pattern.segs, 0, rel, 0);
}

std::string random_hex(std::size_t digits) {
    static std::mutex mu;
    static std::mt19937_64 rng{[] {
        std::random_device rd;
        std::seed_seq seq{rd(), rd(), rd(), rd()};
        return std::mt19937_64(seq);
    }()};
    static const char* hex = "0123456789abcdef";
    std::lock_guard<std::mutex> lock(mu);
    std::string out;
    for (std::size_t i = 0; i < digits; ++i) {
        out.push_back(hex[rng() & 15]);
    }
    return out;
}

} // namespace fsguard::detail

// ---------------------------------------------------------------------------------------------
// Public helpers

namespace fsguard {

std::filesystem::path u8path(std::string_view utf8) { return std::filesystem::path(detail::from_utf8(utf8)); }

std::string to_utf8(const std::filesystem::path& path) { return detail::to_utf8(path.native()); }

std::filesystem::path safe_join(const std::filesystem::path& base, const std::vector<std::string>& parts) {
    using namespace detail;
    std::vector<NString> comps;
    auto reject = [&](Code code, const std::string& part) {
        throw Error(code, "safe_join", u8path(part), std::nullopt, "unsafe name");
    };
    for (const auto& part : parts) {
        if (part.empty()) {
            reject(Code::invalid_path, part);
        }
        std::u32string u = decode_utf8(part);
        bool drive = u.size() >= 2 && u[1] == U':' &&
                     ((u[0] >= U'a' && u[0] <= U'z') || (u[0] >= U'A' && u[0] <= U'Z'));
        if (u[0] == U'/' || u[0] == U'\\' || drive) {
            reject(Code::absolute_path, part);
        }
        std::u32string cur;
        std::vector<std::u32string> pieces;
        for (char32_t c : u) {
            if (c == U'/' || c == U'\\') {
                pieces.push_back(cur);
                cur.clear();
            } else {
                cur.push_back(c);
            }
        }
        pieces.push_back(cur);
        for (const auto& piece : pieces) {
            if (piece.empty() || piece == U".") {
                continue;
            }
            if (piece == U"..") {
                reject(Code::parent_reference, part);
            }
            if (Code c = check_component(piece); c != Code::allowed) {
                reject(c, part);
            }
            std::string utf8;
            for (char32_t cp : piece) {
                append_utf8(utf8, cp);
            }
            comps.push_back(from_utf8(utf8));
        }
    }
    if (comps.empty()) {
        throw Error(Code::invalid_path, "safe_join", base, std::nullopt, "no name left to join");
    }
    NString out = base.native();
    for (const auto& c : comps) {
        if (!out.empty() && out.back() != kSep && out.back() != static_cast<NChar>('/')) {
            out.push_back(kSep);
        }
        out += c;
    }
    return std::filesystem::path(out);
}

} // namespace fsguard
