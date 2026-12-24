// Encodings and the folding of spec Appendix B: fold(s) = NFC(simple_case_fold(NFC(s))) with the
// pinned Unicode 15.1.0 data of unicode_tables.inc, never the data of the C++ library or the
// system, so that every implementation denies the same names.
// SPDX-License-Identifier: MIT OR Apache-2.0
#include "internal.hpp"

#include "unicode_tables.inc"

#include <algorithm>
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

namespace {

constexpr std::uint32_t kByteBase = 0x110000;

// Decodes one UTF-8 sequence at s[i] strictly (no overlong forms, no surrogates); returns its
// length, or 0 for an invalid sequence.
std::size_t utf8_seq(std::string_view s, std::size_t i, char32_t& cp) {
    auto b = [&](std::size_t k) { return static_cast<unsigned char>(s[i + k]); };
    unsigned char c = b(0);
    if (c < 0x80) {
        cp = c;
        return 1;
    }
    std::size_t len = 0;
    char32_t min = 0;
    if (c >= 0xC2 && c <= 0xDF) {
        len = 2;
        cp = c & 0x1F;
        min = 0x80;
    } else if (c >= 0xE0 && c <= 0xEF) {
        len = 3;
        cp = c & 0x0F;
        min = 0x800;
    } else if (c >= 0xF0 && c <= 0xF4) {
        len = 4;
        cp = c & 0x07;
        min = 0x10000;
    } else {
        return 0;
    }
    if (i + len > s.size()) {
        return 0;
    }
    for (std::size_t k = 1; k < len; ++k) {
        if ((b(k) & 0xC0) != 0x80) {
            return 0;
        }
        cp = (cp << 6) | (b(k) & 0x3F);
    }
    if (cp < min || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) {
        return 0;
    }
    return len;
}

} // namespace

bool valid_utf8(std::string_view s) {
    std::size_t i = 0;
    while (i < s.size()) {
        char32_t cp = 0;
        std::size_t n = utf8_seq(s, i, cp);
        if (n == 0) {
            return false;
        }
        i += n;
    }
    return true;
}

std::u32string decode_utf8(std::string_view s) {
    std::u32string out;
    out.reserve(s.size());
    std::size_t i = 0;
    while (i < s.size()) {
        char32_t cp = 0;
        std::size_t n = utf8_seq(s, i, cp);
        if (n == 0) {
            out.push_back(0xFFFD);
            ++i;
        } else {
            out.push_back(cp);
            i += n;
        }
    }
    return out;
}

Units units_of_utf8(std::string_view s) {
    Units out;
    out.reserve(s.size());
    std::size_t i = 0;
    while (i < s.size()) {
        char32_t cp = 0;
        std::size_t n = utf8_seq(s, i, cp);
        if (n == 0) {
            out.push_back(kByteBase + static_cast<unsigned char>(s[i]));
            ++i;
        } else {
            out.push_back(static_cast<std::uint32_t>(cp));
            i += n;
        }
    }
    return out;
}

std::string utf8_of_units(const Units& units) {
    std::string out;
    for (std::uint32_t u : units) {
        bool scalar = u <= 0x10FFFF && (u < 0xD800 || u > 0xDFFF);
        append_utf8(out, scalar ? static_cast<char32_t>(u) : char32_t(0xFFFD));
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

Units units_of_native(const NString& s) {
    Units out;
    out.reserve(s.size());
    for (std::size_t i = 0; i < s.size(); ++i) {
        std::uint32_t c = static_cast<char16_t>(s[i]);
        if (c >= 0xD800 && c <= 0xDBFF && i + 1 < s.size()) {
            std::uint32_t low = static_cast<char16_t>(s[i + 1]);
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
Units units_of_native(const NString& s) { return units_of_utf8(s); }

#endif

NString native_literal(const char* ascii) {
    NString out;
    for (const char* p = ascii; *p != '\0'; ++p) {
        out.push_back(static_cast<NChar>(*p));
    }
    return out;
}

// ---------------------------------------------------------------------------------------------
// Folding

namespace {

namespace u = unicode;

constexpr std::uint32_t kSBase = 0xAC00;
constexpr std::uint32_t kLBase = 0x1100;
constexpr std::uint32_t kVBase = 0x1161;
constexpr std::uint32_t kTBase = 0x11A7;
constexpr std::uint32_t kLCount = 19;
constexpr std::uint32_t kVCount = 21;
constexpr std::uint32_t kTCount = 28;
constexpr std::uint32_t kNCount = kVCount * kTCount;
constexpr std::uint32_t kSCount = kLCount * kNCount;

template <std::size_t N>
std::ptrdiff_t find(const std::uint32_t (&table)[N], std::uint32_t cp) {
    const std::uint32_t* end = table + N;
    const std::uint32_t* it = std::lower_bound(table, end, cp);
    return it != end && *it == cp ? it - table : -1;
}

std::uint8_t ccc(std::uint32_t cp) {
    std::ptrdiff_t i = find(u::kCccCodePoints, cp);
    return i < 0 ? 0 : u::kCccClasses[i];
}

void decompose(std::uint32_t cp, Units& out) {
    std::uint32_t s_index = cp - kSBase;
    if (cp >= kSBase && s_index < kSCount) {
        out.push_back(kLBase + s_index / kNCount);
        out.push_back(kVBase + (s_index % kNCount) / kTCount);
        if (s_index % kTCount != 0) {
            out.push_back(kTBase + s_index % kTCount);
        }
        return;
    }
    std::ptrdiff_t i = find(u::kDecompCodePoints, cp);
    if (i < 0) {
        out.push_back(cp);
        return;
    }
    decompose(u::kDecompFirst[i], out);
    if (u::kDecompSecond[i] != 0) {
        out.push_back(u::kDecompSecond[i]);
    }
}

// Canonical ordering: a stable sort of every run of non-starters by combining class.
void reorder(Units& cps) {
    std::size_t i = 0;
    while (i < cps.size()) {
        if (ccc(cps[i]) == 0) {
            ++i;
            continue;
        }
        std::size_t j = i;
        while (j < cps.size() && ccc(cps[j]) != 0) {
            ++j;
        }
        std::stable_sort(cps.begin() + static_cast<std::ptrdiff_t>(i), cps.begin() + static_cast<std::ptrdiff_t>(j),
                         [](std::uint32_t a, std::uint32_t b) { return ccc(a) < ccc(b); });
        i = j;
    }
}

std::optional<std::uint32_t> compose_pair(std::uint32_t first, std::uint32_t second) {
    if (first >= kLBase && first - kLBase < kLCount) {
        std::uint32_t l_index = first - kLBase;
        if (second >= kVBase && second - kVBase < kVCount) {
            return kSBase + (l_index * kVCount + (second - kVBase)) * kTCount;
        }
        return std::nullopt;
    }
    if (first >= kSBase && first - kSBase < kSCount && (first - kSBase) % kTCount == 0) {
        // kTBase itself is not a trailing consonant; valid ones are kTBase + 1 .. kTBase + 27.
        if (second > kTBase && second - kTBase < kTCount) {
            return first + (second - kTBase);
        }
        return std::nullopt;
    }
    const std::uint32_t* fb = std::begin(u::kComposeFirst);
    const std::uint32_t* fe = std::end(u::kComposeFirst);
    auto range = std::equal_range(fb, fe, first);
    std::size_t lo = static_cast<std::size_t>(range.first - fb);
    std::size_t hi = static_cast<std::size_t>(range.second - fb);
    const std::uint32_t* sb = u::kComposeSecond + lo;
    const std::uint32_t* se = u::kComposeSecond + hi;
    const std::uint32_t* it = std::lower_bound(sb, se, second);
    if (it != se && *it == second) {
        return u::kComposeResult[lo + static_cast<std::size_t>(it - sb)];
    }
    return std::nullopt;
}

Units compose(const Units& cps) {
    Units out;
    out.reserve(cps.size());
    if (cps.empty()) {
        return out;
    }
    out.push_back(cps[0]);
    std::size_t starter = 0;
    // A string that starts with a non-starter has no starter to compose with until the next one;
    // 256 is above every combining class, so nothing counts as unblocked.
    unsigned last_class = ccc(cps[0]) != 0 ? 256u : 0u;
    for (std::size_t i = 1; i < cps.size(); ++i) {
        std::uint32_t cp = cps[i];
        unsigned cp_class = ccc(cp);
        if (last_class < cp_class || last_class == 0) {
            if (auto c = compose_pair(out[starter], cp)) {
                out[starter] = *c;
                continue;
            }
        }
        if (cp_class == 0) {
            starter = out.size();
        }
        last_class = cp_class;
        out.push_back(cp);
    }
    return out;
}

Units nfc(const Units& cps) {
    Units d;
    d.reserve(cps.size());
    for (std::uint32_t cp : cps) {
        decompose(cp, d);
    }
    reorder(d);
    return compose(d);
}

std::uint32_t simple_fold(std::uint32_t cp) {
    std::ptrdiff_t i = find(u::kFoldFrom, cp);
    return i < 0 ? cp : u::kFoldTo[i];
}

} // namespace

Units fold_units(const Units& units) {
    Units folded = nfc(units);
    for (auto& cp : folded) {
        cp = simple_fold(cp);
    }
    return nfc(folded);
}

std::string nfd(std::string_view utf8) {
    Units d;
    for (char32_t cp : decode_utf8(utf8)) {
        decompose(static_cast<std::uint32_t>(cp), d);
    }
    reorder(d);
    return utf8_of_units(d);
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

namespace fsguard {

std::string fold(std::string_view utf8) { return detail::utf8_of_units(detail::fold_utf8(utf8)); }

std::vector<std::uint32_t> fold_code_points(const std::vector<std::uint32_t>& cps) { return detail::fold_units(cps); }

std::filesystem::path u8path(std::string_view utf8) { return std::filesystem::path(detail::from_utf8(utf8)); }

std::string to_utf8(const std::filesystem::path& path) { return detail::to_utf8(path.native()); }

} // namespace fsguard
