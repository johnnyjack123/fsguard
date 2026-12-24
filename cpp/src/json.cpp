// SPDX-License-Identifier: MIT OR Apache-2.0
#include "json.hpp"

#include "internal.hpp"

#include <cerrno>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <limits>

namespace fsguard::detail::json {

const Value* Value::find(std::string_view key) const noexcept {
    for (const auto& member : object) {
        if (member.first == key) {
            return &member.second;
        }
    }
    return nullptr;
}

namespace {

// Deeply nested documents would otherwise exhaust the stack.
constexpr int kMaxDepth = 256;
// Policies (spec 10.7): at most 64 levels and integers up to 2^53 - 1.
constexpr int kStrictDepth = 64;
constexpr std::int64_t kMaxInt = (std::int64_t(1) << 53) - 1;

class Parser {
public:
    Parser(std::string_view text, bool strict) : text_(text), strict_(strict) {}

    Value document() {
        Value v = value(0);
        skip_ws();
        if (pos_ != text_.size()) {
            error("unexpected trailing characters");
        }
        return v;
    }

private:
    std::string_view text_;
    bool strict_ = false;
    std::size_t pos_ = 0;

    [[noreturn]] void error(const std::string& message) const { throw ParseError(message, pos_); }

    void skip_ws() {
        while (pos_ < text_.size()) {
            char c = text_[pos_];
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                ++pos_;
            } else {
                break;
            }
        }
    }

    bool consume(std::string_view literal) {
        if (text_.substr(pos_, literal.size()) == literal) {
            pos_ += literal.size();
            return true;
        }
        return false;
    }

    Value value(int depth) {
        if (depth > kMaxDepth) {
            error("document nested too deeply");
        }
        skip_ws();
        if (pos_ >= text_.size()) {
            error("unexpected end of input");
        }
        char c = text_[pos_];
        Value v;
        if (strict_ && (c == '{' || c == '[') && depth + 1 > kStrictDepth) {
            error("nesting deeper than 64 levels");
        }
        if (c == '{') {
            v.type = Type::object;
            ++pos_;
            skip_ws();
            if (pos_ < text_.size() && text_[pos_] == '}') {
                ++pos_;
                return v;
            }
            for (;;) {
                skip_ws();
                if (pos_ >= text_.size() || text_[pos_] != '"') {
                    error("expected a string key");
                }
                std::size_t at = pos_;
                std::string key = string_literal();
                if (strict_ && v.find(key) != nullptr) {
                    pos_ = at;
                    error("duplicate key \"" + key + "\"");
                }
                skip_ws();
                if (pos_ >= text_.size() || text_[pos_] != ':') {
                    error("expected ':'");
                }
                ++pos_;
                v.object.emplace_back(std::move(key), value(depth + 1));
                skip_ws();
                if (pos_ < text_.size() && text_[pos_] == ',') {
                    ++pos_;
                    continue;
                }
                if (pos_ < text_.size() && text_[pos_] == '}') {
                    ++pos_;
                    return v;
                }
                error("expected ',' or '}'");
            }
        }
        if (c == '[') {
            v.type = Type::array;
            ++pos_;
            skip_ws();
            if (pos_ < text_.size() && text_[pos_] == ']') {
                ++pos_;
                return v;
            }
            for (;;) {
                v.array.push_back(value(depth + 1));
                skip_ws();
                if (pos_ < text_.size() && text_[pos_] == ',') {
                    ++pos_;
                    continue;
                }
                if (pos_ < text_.size() && text_[pos_] == ']') {
                    ++pos_;
                    return v;
                }
                error("expected ',' or ']'");
            }
        }
        if (c == '"') {
            v.type = Type::string;
            v.string = string_literal();
            return v;
        }
        if (consume("true")) {
            v.type = Type::boolean;
            v.boolean = true;
            return v;
        }
        if (consume("false")) {
            v.type = Type::boolean;
            return v;
        }
        if (consume("null")) {
            return v;
        }
        if (c == '-' || (c >= '0' && c <= '9')) {
            return number();
        }
        error("unexpected character");
    }

    Value number() {
        std::size_t start = pos_;
        bool integral = true;
        if (text_[pos_] == '-') {
            ++pos_;
        }
        if (pos_ >= text_.size()) {
            error("invalid number");
        }
        if (text_[pos_] == '0') {
            ++pos_;
        } else if (text_[pos_] >= '1' && text_[pos_] <= '9') {
            while (pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9') {
                ++pos_;
            }
        } else {
            error("invalid number");
        }
        if (pos_ < text_.size() && text_[pos_] == '.') {
            integral = false;
            ++pos_;
            if (pos_ >= text_.size() || text_[pos_] < '0' || text_[pos_] > '9') {
                error("invalid number");
            }
            while (pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9') {
                ++pos_;
            }
        }
        if (pos_ < text_.size() && (text_[pos_] == 'e' || text_[pos_] == 'E')) {
            integral = false;
            ++pos_;
            if (pos_ < text_.size() && (text_[pos_] == '+' || text_[pos_] == '-')) {
                ++pos_;
            }
            if (pos_ >= text_.size() || text_[pos_] < '0' || text_[pos_] > '9') {
                error("invalid number");
            }
            while (pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9') {
                ++pos_;
            }
        }
        std::string literal(text_.substr(start, pos_ - start));
        if (strict_) {
            if (!integral || literal[0] == '-') {
                pos_ = start;
                error("number " + literal + " is not a non-negative integer without fraction or exponent");
            }
            if (literal.size() > 16 || std::strtoll(literal.c_str(), nullptr, 10) > kMaxInt) {
                pos_ = start;
                error("number " + literal + " is larger than 2^53 - 1");
            }
        }
        Value v;
        v.type = Type::number;
        v.number = std::strtod(literal.c_str(), nullptr);
        if (integral) {
            errno = 0;
            long long parsed = std::strtoll(literal.c_str(), nullptr, 10);
            if (errno != ERANGE) {
                v.is_integer = true;
                v.integer = static_cast<std::int64_t>(parsed);
            }
        }
        return v;
    }

    unsigned hex4() {
        if (pos_ + 4 > text_.size()) {
            error("truncated \\u escape");
        }
        unsigned code = 0;
        for (int i = 0; i < 4; ++i) {
            char c = text_[pos_++];
            code <<= 4;
            if (c >= '0' && c <= '9') {
                code |= static_cast<unsigned>(c - '0');
            } else if (c >= 'a' && c <= 'f') {
                code |= static_cast<unsigned>(c - 'a' + 10);
            } else if (c >= 'A' && c <= 'F') {
                code |= static_cast<unsigned>(c - 'A' + 10);
            } else {
                error("invalid \\u escape");
            }
        }
        return code;
    }

    static void append_utf8(std::string& out, char32_t cp) {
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

    std::string string_literal() {
        ++pos_; // opening quote
        std::string out;
        for (;;) {
            if (pos_ >= text_.size()) {
                error("unterminated string");
            }
            unsigned char c = static_cast<unsigned char>(text_[pos_++]);
            if (c == '"') {
                if (strict_ && out.find('\0') != std::string::npos) {
                    error("NUL character in a string");
                }
                return out;
            }
            if (c < 0x20) {
                error("control character in string");
            }
            if (c != '\\') {
                out.push_back(static_cast<char>(c));
                continue;
            }
            if (pos_ >= text_.size()) {
                error("unterminated escape");
            }
            char e = text_[pos_++];
            switch (e) {
            case '"': out.push_back('"'); break;
            case '\\': out.push_back('\\'); break;
            case '/': out.push_back('/'); break;
            case 'b': out.push_back('\b'); break;
            case 'f': out.push_back('\f'); break;
            case 'n': out.push_back('\n'); break;
            case 'r': out.push_back('\r'); break;
            case 't': out.push_back('\t'); break;
            case 'u': {
                char32_t cp = hex4();
                if (cp >= 0xD800 && cp <= 0xDBFF) {
                    if (pos_ + 6 <= text_.size() && text_[pos_] == '\\' && text_[pos_ + 1] == 'u') {
                        pos_ += 2;
                        char32_t low = hex4();
                        if (low < 0xDC00 || low > 0xDFFF) {
                            error("invalid surrogate pair");
                        }
                        cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
                    } else {
                        error("unpaired surrogate");
                    }
                } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                    error("unpaired surrogate");
                }
                append_utf8(out, cp);
                break;
            }
            default: error("invalid escape");
            }
        }
    }
};

void dump_string(std::string& out, const std::string& s) {
    out.push_back('"');
    for (char ch : s) {
        auto c = static_cast<unsigned char>(ch);
        switch (c) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (c < 0x20) {
                char buf[8];
                std::snprintf(buf, sizeof buf, "\\u%04x", static_cast<unsigned>(c));
                out += buf;
            } else {
                out.push_back(ch);
            }
        }
    }
    out.push_back('"');
}

void dump_into(std::string& out, const Value& v) {
    switch (v.type) {
    case Type::null: out += "null"; break;
    case Type::boolean: out += v.boolean ? "true" : "false"; break;
    case Type::number:
        if (v.is_integer) {
            out += std::to_string(v.integer);
        } else {
            char buf[40];
            std::snprintf(buf, sizeof buf, "%.17g", v.number);
            out += buf;
        }
        break;
    case Type::string: dump_string(out, v.string); break;
    case Type::array:
        out.push_back('[');
        for (std::size_t i = 0; i < v.array.size(); ++i) {
            if (i != 0) {
                out.push_back(',');
            }
            dump_into(out, v.array[i]);
        }
        out.push_back(']');
        break;
    case Type::object:
        out.push_back('{');
        for (std::size_t i = 0; i < v.object.size(); ++i) {
            if (i != 0) {
                out.push_back(',');
            }
            dump_string(out, v.object[i].first);
            out.push_back(':');
            dump_into(out, v.object[i].second);
        }
        out.push_back('}');
        break;
    }
}

} // namespace

Value parse(std::string_view text) {
    // A UTF-8 byte order mark is tolerated because editors on Windows like to add one.
    if (text.size() >= 3 && static_cast<unsigned char>(text[0]) == 0xEF &&
        static_cast<unsigned char>(text[1]) == 0xBB && static_cast<unsigned char>(text[2]) == 0xBF) {
        text.remove_prefix(3);
    }
    return Parser(text, false).document();
}

Value parse_strict(std::string_view text) {
    if (text.size() >= 3 && static_cast<unsigned char>(text[0]) == 0xEF &&
        static_cast<unsigned char>(text[1]) == 0xBB && static_cast<unsigned char>(text[2]) == 0xBF) {
        throw ParseError("policy JSON must not start with a byte order mark", 0);
    }
    if (!valid_utf8(text)) {
        throw ParseError("policy JSON is not valid UTF-8", 0);
    }
    return Parser(text, true).document();
}

std::string dump(const Value& value) {
    std::string out;
    dump_into(out, value);
    return out;
}

} // namespace fsguard::detail::json
