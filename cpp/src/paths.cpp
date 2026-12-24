// Shape validation, lexical normalization and safe joining (spec 4.1, 4.2, 6.6).
// SPDX-License-Identifier: MIT OR Apache-2.0
#include "internal.hpp"

#include <algorithm>

namespace fsguard::detail {

// ---------------------------------------------------------------------------------------------
// NPath and Loc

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

NPath NPath::first(std::size_t k) const {
    NPath p;
    p.prefix = prefix;
    p.comps.assign(comps.begin(), comps.begin() + static_cast<std::ptrdiff_t>(std::min(k, comps.size())));
    return p;
}

NPath Loc::full() const {
    NPath p = base;
    p.comps.insert(p.comps.end(), rel.begin(), rel.end());
    return p;
}

// ---------------------------------------------------------------------------------------------
// Component rules

namespace {

bool is_device_name(const std::u16string& c) {
    std::u16string base = c.substr(0, c.find(u'.'));
    while (!base.empty() && base.back() == u' ') {
        base.pop_back();
    }
    for (auto& ch : base) {
        if (ch >= u'a' && ch <= u'z') {
            ch = static_cast<char16_t>(ch - u'a' + u'A');
        }
    }
    static const char16_t* const fixed[] = {u"CON", u"PRN", u"AUX", u"NUL", u"CONIN$", u"CONOUT$"};
    for (const char16_t* name : fixed) {
        if (base == name) {
            return true;
        }
    }
    if (base.size() == 4 && (base.compare(0, 3, u"COM") == 0 || base.compare(0, 3, u"LPT") == 0)) {
        char16_t d = base[3];
        return (d >= u'0' && d <= u'9') || d == 0x00B9 || d == 0x00B2 || d == 0x00B3;
    }
    return false;
}

std::u16string utf16_of(std::string_view utf8) {
    std::u16string out;
    for (char32_t cp : decode_utf8(utf8)) {
        if (cp >= 0x10000) {
            cp -= 0x10000;
            out.push_back(static_cast<char16_t>(0xD800 + (cp >> 10)));
            out.push_back(static_cast<char16_t>(0xDC00 + (cp & 0x3FF)));
        } else {
            out.push_back(static_cast<char16_t>(cp));
        }
    }
    return out;
}

} // namespace

Code check_component_u16(const std::u16string& c) {
    if (c.size() > 255) {
        return Code::invalid_path;
    }
    for (char16_t u : c) {
        if (u < 0x20 || u == u'<' || u == u'>' || u == u'"' || u == u'|' || u == u'?' || u == u'*') {
            return Code::invalid_path;
        }
    }
    if (c.find(u':') != std::u16string::npos) {
        return Code::alternate_data_stream;
    }
    if (!c.empty() && (c.back() == u'.' || c.back() == u' ')) {
        return Code::trailing_dot_or_space;
    }
    if (is_device_name(c)) {
        return Code::device_name;
    }
    return Code::allowed;
}

Code check_component_portable(std::string_view utf8) {
    if (utf8.size() > 255) {
        return Code::invalid_path;
    }
    return check_component_u16(utf16_of(utf8));
}

// ---------------------------------------------------------------------------------------------
// Normalization

#ifdef _WIN32

namespace {

bool is_sep(wchar_t c) { return c == L'\\' || c == L'/'; }

bool is_drive(const std::wstring& s) {
    return s.size() >= 2 && s[0] < 128 &&
           ((s[0] >= L'a' && s[0] <= L'z') || (s[0] >= L'A' && s[0] <= L'Z')) && s[1] == L':';
}

// Two separators and `.` or `?` and a separator, or `\??\` (any separators: fail closed).
bool device_prefix(const std::wstring& w) {
    if (w.size() >= 4 && is_sep(w[0]) && is_sep(w[1]) && (w[2] == L'.' || w[2] == L'?') && is_sep(w[3])) {
        return true;
    }
    if (w.size() >= 4 && is_sep(w[0]) && w[1] == L'?' && w[2] == L'?' && is_sep(w[3])) {
        return true;
    }
    return w.size() == 3 && is_sep(w[0]) && is_sep(w[1]) && (w[2] == L'.' || w[2] == L'?');
}

bool iequals_ascii(std::wstring_view a, std::wstring_view b) {
    if (a.size() != b.size()) {
        return false;
    }
    for (std::size_t i = 0; i < a.size(); ++i) {
        wchar_t x = a[i];
        wchar_t y = b[i];
        if (x >= L'a' && x <= L'z') {
            x = static_cast<wchar_t>(x - 32);
        }
        if (y >= L'a' && y <= L'z') {
            y = static_cast<wchar_t>(y - 32);
        }
        if (x != y) {
            return false;
        }
    }
    return true;
}

// Splits on '\', keeping empty pieces (they are skipped later, like "." is).
std::vector<std::wstring> split_bs(std::wstring_view s) {
    std::vector<std::wstring> out;
    std::wstring cur;
    for (wchar_t c : s) {
        if (c == L'\\') {
            out.push_back(cur);
            cur.clear();
        } else {
            cur.push_back(c);
        }
    }
    out.push_back(cur);
    return out;
}

std::u16string u16(const std::wstring& w) { return std::u16string(w.begin(), w.end()); }

} // namespace

NPath parse_trusted(const NString& raw) {
    NPath p;
    std::wstring s = raw;
    std::replace(s.begin(), s.end(), L'/', L'\\');
    if (s.size() >= 8 && iequals_ascii(std::wstring_view(s).substr(0, 8), L"\\\\?\\UNC\\")) {
        s = L"\\\\" + s.substr(8);
    } else if (s.size() >= 4 && s.compare(0, 4, L"\\\\?\\") == 0) {
        std::wstring rest = s.substr(4);
        if (is_drive(rest)) {
            s = rest;
        } else {
            // A volume GUID path or another verbatim form stays verbatim.
            std::size_t end = rest.find(L'\\');
            p.prefix = L"\\\\?\\" + rest.substr(0, end);
            std::wstring tail = end == std::wstring::npos ? std::wstring() : rest.substr(end + 1);
            for (auto& c : split_bs(tail)) {
                if (!c.empty() && c != L".") {
                    if (c == L"..") {
                        if (!p.comps.empty()) {
                            p.comps.pop_back();
                        }
                    } else {
                        p.comps.push_back(c);
                    }
                }
            }
            return p;
        }
    }
    std::wstring rest;
    if (is_drive(s)) {
        p.prefix = s.substr(0, 2);
        rest = s.size() > 3 ? s.substr(3) : std::wstring();
    } else if (s.size() >= 2 && s[0] == L'\\' && s[1] == L'\\') {
        std::wstring tail = s.substr(2);
        std::size_t a = tail.find(L'\\');
        std::wstring server = tail.substr(0, a);
        std::wstring after = a == std::wstring::npos ? std::wstring() : tail.substr(a + 1);
        std::size_t b = after.find(L'\\');
        std::wstring share = after.substr(0, b);
        p.prefix = L"\\\\" + server + L"\\" + share;
        rest = b == std::wstring::npos ? std::wstring() : after.substr(b + 1);
    } else {
        rest = s;
    }
    for (auto& c : split_bs(rest)) {
        if (c.empty() || c == L".") {
            continue;
        }
        if (c == L"..") {
            if (!p.comps.empty()) {
                p.comps.pop_back();
            }
            continue;
        }
        p.comps.push_back(c);
    }
    return p;
}

Code normalize(const NString& raw, NPath& out) {
    const std::wstring& w = raw;
    if (w.empty() || w.find(L'\0') != std::wstring::npos) {
        return Code::invalid_path;
    }
    std::wstring s = w;
    if (device_prefix(w)) {
        if (w.compare(0, 4, L"\\\\?\\") != 0) {
            return Code::device_namespace;
        }
        std::wstring rest = w.substr(4);
        bool unc = rest.size() >= 4 && iequals_ascii(std::wstring_view(rest).substr(0, 3), L"UNC") &&
                   rest[3] == L'\\';
        if (rest.size() >= 3 && is_drive(rest) && rest[2] == L'\\') {
            s = rest;
        } else if (unc) {
            s = L"\\\\" + rest.substr(4);
        } else {
            return Code::device_namespace;
        }
        if (device_prefix(s)) {
            return Code::device_namespace;
        }
    }
    std::replace(s.begin(), s.end(), L'/', L'\\');
    NString prefix;
    std::vector<std::wstring> user;
    std::vector<NString> stack;
    bool unc = false;
    if (s.size() >= 2 && s[0] == L'\\' && s[1] == L'\\') {
        std::wstring tail = s.substr(2);
        std::size_t a = tail.find(L'\\');
        std::wstring server = tail.substr(0, a);
        std::wstring after = a == std::wstring::npos ? std::wstring() : tail.substr(a + 1);
        std::size_t b = after.find(L'\\');
        std::wstring share = a == std::wstring::npos ? std::wstring() : after.substr(0, b);
        std::wstring rest = (a == std::wstring::npos || b == std::wstring::npos) ? std::wstring() : after.substr(b + 1);
        if (server == L"." || server == L"?") {
            return Code::device_namespace;
        }
        if (server.empty() || share.empty()) {
            return Code::invalid_path;
        }
        prefix = L"\\\\" + server + L"\\" + share;
        user = split_bs(rest);
        unc = true;
    } else if (is_drive(s)) {
        if (s.size() < 3 || s[2] != L'\\') {
            return Code::ambiguous_path;
        }
        prefix = s.substr(0, 2);
        user = split_bs(std::wstring_view(s).substr(3));
    } else if (s[0] == L'\\') {
        return Code::ambiguous_path;
    } else {
        NPath cwd = parse_trusted(plat::current_dir());
        if (cwd.prefix.empty()) {
            return Code::invalid_path;
        }
        prefix = cwd.prefix;
        unc = cwd.prefix.size() >= 2 && cwd.prefix[0] == L'\\' && cwd.prefix[1] == L'\\';
        stack = cwd.comps;
        user = split_bs(s);
    }
    for (const auto& c : user) {
        if (c.empty() || c == L"." || c == L"..") {
            continue;
        }
        if (Code code = check_component_u16(u16(c)); code != Code::allowed) {
            return code;
        }
    }
    for (auto& c : user) {
        if (c.empty() || c == L".") {
            continue;
        }
        if (c == L"..") {
            if (!stack.empty()) {
                stack.pop_back();
            }
        } else {
            stack.push_back(c);
        }
    }
    out.prefix = prefix;
    out.comps = stack;
    // The verbatim form (`\\?\` + path, or `\\?\UNC\` + path without its leading `\\`) must fit
    // a UNICODE_STRING; a longer path could wrap around to a short one.
    std::size_t len = out.str().size();
    std::size_t verbatim_len = unc ? len + 6 : len + 4;
    if (verbatim_len > 32767) {
        return Code::invalid_path;
    }
    return Code::allowed;
}

bool looks_absolute(std::string_view s) {
    return !s.empty() && (s[0] == '\\' || s[0] == '/' || (s.size() >= 2 && s[1] == ':'));
}

#else

NPath parse_trusted(const NString& raw) {
    NPath p;
    std::string cur;
    auto flush = [&] {
        if (cur.empty() || cur == ".") {
        } else if (cur == "..") {
            if (!p.comps.empty()) {
                p.comps.pop_back();
            }
        } else {
            p.comps.push_back(cur);
        }
        cur.clear();
    };
    for (char c : raw) {
        if (c == '/') {
            flush();
        } else {
            cur.push_back(c);
        }
    }
    flush();
    return p;
}

Code normalize(const NString& raw, NPath& out) {
    if (raw.empty() || raw.find('\0') != std::string::npos) {
        return Code::invalid_path;
    }
    std::size_t start = 0;
    while (start <= raw.size()) {
        std::size_t end = raw.find('/', start);
        if (end == std::string::npos) {
            end = raw.size();
        }
        if (end - start > 255) {
            return Code::invalid_path;
        }
        start = end + 1;
    }
    std::string abs = raw;
    if (raw[0] != '/') {
        std::string cwd = plat::current_dir();
        if (cwd.empty() || cwd[0] != '/') {
            return Code::invalid_path;
        }
        abs = cwd + "/" + raw;
    }
    out = parse_trusted(abs);
    if (out.str().size() > 4095) {
        return Code::invalid_path;
    }
    return Code::allowed;
}

bool looks_absolute(std::string_view) { return false; }

#endif

// ---------------------------------------------------------------------------------------------
// Comparisons

bool lenient_eq(const NString& a, const NString& b) { return a == b || fold_native(a) == fold_native(b); }

bool same_path(const NPath& a, const NPath& b) {
    if (a.comps.size() != b.comps.size() || !lenient_eq(a.prefix, b.prefix)) {
        return false;
    }
    for (std::size_t i = 0; i < a.comps.size(); ++i) {
        if (!lenient_eq(a.comps[i], b.comps[i])) {
            return false;
        }
    }
    return true;
}

std::optional<std::vector<NString>> rel_under(const NPath& root, const NPath& path) {
    if (path.comps.size() < root.comps.size() || !lenient_eq(root.prefix, path.prefix)) {
        return std::nullopt;
    }
    for (std::size_t i = 0; i < root.comps.size(); ++i) {
        if (!lenient_eq(root.comps[i], path.comps[i])) {
            return std::nullopt;
        }
    }
    return std::vector<NString>(path.comps.begin() + static_cast<std::ptrdiff_t>(root.comps.size()),
                                path.comps.end());
}

bool is_proc(const NPath& p) {
#ifdef __linux__
    return p.prefix.empty() && !p.comps.empty() && p.comps[0] == "proc";
#else
    (void)p;
    return false;
#endif
}

} // namespace fsguard::detail

// ---------------------------------------------------------------------------------------------
// safe_join

namespace fsguard {

std::filesystem::path safe_join(const std::filesystem::path& base, const std::vector<std::string>& parts) {
    using namespace detail;
    std::vector<std::string> comps;
    for (const auto& p : parts) {
        auto reject = [&](Code code) { throw Fail(code, OpKind::safe_join, u8path(p)).error(); };
        if (p.empty() || !valid_utf8(p)) {
            reject(Code::invalid_path);
        }
        bool drive = p.size() >= 2 && p[1] == ':' && ((p[0] >= 'a' && p[0] <= 'z') || (p[0] >= 'A' && p[0] <= 'Z'));
        if (p[0] == '/' || p[0] == '\\' || drive) {
            reject(Code::absolute_path);
        }
        std::string cur;
        std::vector<std::string> pieces;
        for (char c : p) {
            if (c == '/' || c == '\\') {
                pieces.push_back(cur);
                cur.clear();
            } else {
                cur.push_back(c);
            }
        }
        pieces.push_back(cur);
        for (const auto& c : pieces) {
            if (c.empty() || c == ".") {
                continue;
            }
            if (c == "..") {
                reject(Code::parent_reference);
            }
            if (Code code = check_component_portable(c); code != Code::allowed) {
                reject(code);
            }
            comps.push_back(c);
        }
    }
    if (comps.empty()) {
        throw Fail(Code::invalid_path, OpKind::safe_join, base).error();
    }
    std::filesystem::path out = base;
    for (const auto& c : comps) {
        out /= u8path(c);
    }
    return out;
}

} // namespace fsguard

namespace fsguard::detail {

NString temp_name(const NString& name, const char* tag) {
    NString s = native_literal(".") + name + from_utf8(".fsguard-" + random_hex(8) + "." + tag);
    // Windows counts UTF-16 code units, POSIX bytes.
    if (s.size() > 255) {
        // A name near the length limit leaves no room for the usual temporary name.
        return from_utf8(".fsguard-" + random_hex(16) + "." + tag);
    }
    return s;
}

namespace {

// Length of one unit of units_of_native in the native encoding.
std::size_t native_length(std::uint32_t u) {
#ifdef _WIN32
    return u >= 0x10000 && u <= 0x10FFFF ? 2 : 1;
#else
    if (u > 0x10FFFF) {
        return 1; // a byte that is not valid UTF-8
    }
    return u < 0x80 ? 1 : u < 0x800 ? 2 : u < 0x10000 ? 3 : 4;
#endif
}

} // namespace

NString trash_name(const NString& prefix, const NString& name) {
    // Windows counts UTF-16 code units, POSIX bytes (spec 4.1).
    constexpr std::size_t kLimit = 255;
    constexpr std::size_t kMaxExtension = 16;
    if (prefix.size() + name.size() <= kLimit) {
        return prefix + name;
    }
    NString ext;
    std::size_t dot = name.rfind(static_cast<NChar>('.'));
    if (dot != NString::npos && dot != 0 && name.size() - dot <= kMaxExtension) {
        ext = name.substr(dot);
    }
    NString stem = name.substr(0, name.size() - ext.size());
    std::size_t used = prefix.size() + ext.size();
    std::size_t budget = used < kLimit ? kLimit - used : 0;
    // Whole characters only: a surrogate pair or a UTF-8 sequence is never split.
    std::size_t keep = 0;
    for (std::uint32_t u : units_of_native(stem)) {
        std::size_t len = native_length(u);
        if (keep + len > budget) {
            break;
        }
        keep += len;
    }
    return prefix + stem.substr(0, keep) + ext;
}

} // namespace fsguard::detail
