// Deny patterns (spec section 5): a strict gitignore subset, matched on folded names (Appendix B),
// so case-insensitive and normalization-insensitive on every platform.
// SPDX-License-Identifier: MIT OR Apache-2.0
#include "internal.hpp"

#include <stdexcept>

namespace fsguard::detail {

namespace {

// Literal runs folded on their own; `*` and `?` stay wildcards, `**` inside a component is `*`.
std::vector<Pattern::Tok> tokens(const std::string& comp) {
    std::vector<Pattern::Tok> out;
    std::string lit;
    auto flush = [&] {
        if (!lit.empty()) {
            for (std::uint32_t cp : fold_utf8(lit)) {
                out.push_back({Pattern::Tok::lit, cp});
            }
            lit.clear();
        }
    };
    for (char c : comp) {
        if (c == '*') {
            flush();
            if (out.empty() || out.back().kind != Pattern::Tok::star) {
                out.push_back({Pattern::Tok::star, 0});
            }
        } else if (c == '?') {
            flush();
            out.push_back({Pattern::Tok::one, 0});
        } else {
            lit.push_back(c);
        }
    }
    flush();
    return out;
}

// Iterative glob matching that backtracks to the last `*`.
bool glob(const std::vector<Pattern::Tok>& p, const Units& s) {
    std::size_t pi = 0;
    std::size_t si = 0;
    bool have_star = false;
    std::size_t star = 0;
    std::size_t mark = 0;
    while (si < s.size()) {
        if (pi < p.size() && p[pi].kind == Pattern::Tok::star) {
            have_star = true;
            star = pi;
            mark = si;
            ++pi;
        } else if (pi < p.size() && p[pi].kind == Pattern::Tok::one) {
            ++pi;
            ++si;
        } else if (pi < p.size() && p[pi].kind == Pattern::Tok::lit && p[pi].cp == s[si]) {
            ++pi;
            ++si;
        } else if (have_star) {
            ++mark;
            pi = star + 1;
            si = mark;
        } else {
            return false;
        }
    }
    while (pi < p.size() && p[pi].kind == Pattern::Tok::star) {
        ++pi;
    }
    return pi == p.size();
}

bool full(const std::vector<Pattern::Seg>& segs, std::size_t si, const std::vector<Units>& comps, std::size_t ci,
          std::size_t cend) {
    if (si == segs.size()) {
        return ci == cend;
    }
    if (segs[si].globstar) {
        for (std::size_t i = ci; i <= cend; ++i) {
            if (full(segs, si + 1, comps, i, cend)) {
                return true;
            }
        }
        return false;
    }
    if (ci == cend) {
        return false;
    }
    return glob(segs[si].toks, comps[ci]) && full(segs, si + 1, comps, ci + 1, cend);
}

} // namespace

Pattern Pattern::parse(std::string_view src) {
    auto bad = [&](const char* why) {
        throw std::invalid_argument("invalid deny pattern \"" + std::string(src) + "\": " + why);
    };
    if (src.empty()) {
        bad("empty");
    }
    if (src.find('\0') != std::string_view::npos) {
        bad("contains NUL");
    }
    if (!valid_utf8(src)) {
        bad("not valid UTF-8");
    }
    if (src[0] == '!') {
        bad("negation (!) is not supported");
    }
    if (src.find_first_of("[]{}") != std::string_view::npos) {
        bad("character classes and braces ([ ] { }) are not supported");
    }
    std::string norm(src);
    for (auto& c : norm) {
        if (c == '\\') {
            c = '/';
        }
    }
    while (!norm.empty() && norm.back() == '/') {
        norm.pop_back();
    }
    Pattern p;
    p.source_ = std::string(src);
    p.anchored_ = norm.find('/') != std::string::npos;
    std::string cur;
    std::vector<std::string> comps;
    for (char c : norm) {
        if (c == '/') {
            comps.push_back(cur);
            cur.clear();
        } else {
            cur.push_back(c);
        }
    }
    comps.push_back(cur);
    for (const auto& c : comps) {
        if (c.empty()) {
            continue;
        }
        if (c == "." || c == "..") {
            bad("a component . or .. is not allowed");
        }
        Seg seg;
        if (c == "**") {
            seg.globstar = true;
        } else {
            seg.toks = tokens(c);
        }
        p.segs_.push_back(std::move(seg));
    }
    if (p.segs_.empty()) {
        bad("no component");
    }
    return p;
}

bool Pattern::matches(const std::vector<Units>& rel) const {
    if (rel.empty()) {
        return false;
    }
    if (!anchored_) {
        if (segs_[0].globstar) {
            return true;
        }
        for (const auto& c : rel) {
            if (glob(segs_[0].toks, c)) {
                return true;
            }
        }
        return false;
    }
    for (std::size_t k = 1; k <= rel.size(); ++k) {
        if (full(segs_, 0, rel, 0, k)) {
            return true;
        }
    }
    return false;
}

} // namespace fsguard::detail
