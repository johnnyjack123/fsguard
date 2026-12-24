// A small JSON reader and writer for policy documents (and the conformance runner).
// SPDX-License-Identifier: MIT OR Apache-2.0
#pragma once

#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace fsguard::detail::json {

enum class Type { null, boolean, number, string, array, object };

struct Value {
    Type type = Type::null;
    bool boolean = false;
    double number = 0;
    // Set when the number is written without fraction or exponent and fits into 64 bits.
    bool is_integer = false;
    std::int64_t integer = 0;
    std::string string; // UTF-8, may contain NUL characters
    std::vector<Value> array;
    std::vector<std::pair<std::string, Value>> object;

    bool is_null() const noexcept { return type == Type::null; }
    bool is_bool() const noexcept { return type == Type::boolean; }
    bool is_number() const noexcept { return type == Type::number; }
    bool is_string() const noexcept { return type == Type::string; }
    bool is_array() const noexcept { return type == Type::array; }
    bool is_object() const noexcept { return type == Type::object; }

    // First member with this key, or nullptr.
    const Value* find(std::string_view key) const noexcept;
};

class ParseError : public std::runtime_error {
public:
    ParseError(const std::string& message, std::size_t offset)
        : std::runtime_error(message + " at offset " + std::to_string(offset)), offset_(offset) {}
    std::size_t offset() const noexcept { return offset_; }

private:
    std::size_t offset_;
};

Value parse(std::string_view text);
// The strict reader of policy files (spec 10.7): RFC 8259 only, no byte order mark, valid UTF-8,
// no duplicate keys, at most 64 levels, no NUL in strings, and numbers only as non-negative
// integers without fraction or exponent up to 2^53 - 1.
Value parse_strict(std::string_view text);
std::string dump(const Value& value);

} // namespace fsguard::detail::json
