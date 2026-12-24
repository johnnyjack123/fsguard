"""The strict JSON reader for policy documents (spec 10.7).

``json.loads`` accepts duplicate keys, ``NaN``, floats, signed numbers, unpaired surrogate escapes
and nesting deep enough to exhaust the stack. The same policy must mean the same in all six
implementations, so this small recursive-descent reader accepts exactly RFC 8259 minus those.
"""

from __future__ import annotations

from typing import Any

MAX_DEPTH = 64
MAX_INT = (1 << 53) - 1
_WS = " \t\n\r"
_ESCAPES = {'"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}


class JsonError(Exception):
    """The text is not a policy document the strict reader accepts."""


class _Reader:
    def __init__(self, text: str) -> None:
        self.s = text
        self.i = 0

    def fail(self, what: str) -> JsonError:
        return JsonError(f"{what} at offset {self.i}")

    def ws(self) -> None:
        s, i = self.s, self.i
        while i < len(s) and s[i] in _WS:
            i += 1
        self.i = i

    def value(self, depth: int) -> Any:
        self.ws()
        if self.i >= len(self.s):
            raise self.fail("unexpected end of input")
        c = self.s[self.i]
        if c == "{":
            return self.obj(depth + 1)
        if c == "[":
            return self.arr(depth + 1)
        if c == '"':
            return self.string()
        if c == "-" or c.isdigit():
            return self.number()
        for word, val in (("true", True), ("false", False), ("null", None)):
            if self.s.startswith(word, self.i):
                self.i += len(word)
                return val
        raise self.fail(f"unexpected character {c!r}")

    def obj(self, depth: int) -> dict[str, Any]:
        if depth > MAX_DEPTH:
            raise self.fail(f"nesting deeper than {MAX_DEPTH} levels")
        self.i += 1
        out: dict[str, Any] = {}
        self.ws()
        if self.peek() == "}":
            self.i += 1
            return out
        while True:
            self.ws()
            if self.peek() != '"':
                raise self.fail("expected a string key")
            key = self.string()
            if key in out:
                raise self.fail(f"duplicate key {key!r}")
            self.ws()
            if self.peek() != ":":
                raise self.fail("expected ':'")
            self.i += 1
            out[key] = self.value(depth)
            self.ws()
            c = self.peek()
            self.i += 1
            if c == "}":
                return out
            if c != ",":
                raise self.fail("expected ',' or '}'")

    def arr(self, depth: int) -> list[Any]:
        if depth > MAX_DEPTH:
            raise self.fail(f"nesting deeper than {MAX_DEPTH} levels")
        self.i += 1
        out: list[Any] = []
        self.ws()
        if self.peek() == "]":
            self.i += 1
            return out
        while True:
            out.append(self.value(depth))
            self.ws()
            c = self.peek()
            self.i += 1
            if c == "]":
                return out
            if c != ",":
                raise self.fail("expected ',' or ']'")

    def peek(self) -> str:
        return self.s[self.i] if self.i < len(self.s) else ""

    def hex4(self) -> int:
        digits = self.s[self.i : self.i + 4]
        if len(digits) != 4 or any(c not in "0123456789abcdefABCDEF" for c in digits):
            raise self.fail("invalid \\u escape")
        self.i += 4
        return int(digits, 16)

    def string(self) -> str:
        self.i += 1
        s = self.s
        out: list[str] = []
        while True:
            if self.i >= len(s):
                raise self.fail("unterminated string")
            c = s[self.i]
            self.i += 1
            if c == '"':
                return "".join(out)
            if c == "\\":
                e = s[self.i : self.i + 1]
                self.i += 1
                if e in _ESCAPES:
                    out.append(_ESCAPES[e])
                    continue
                if e != "u":
                    raise self.fail("invalid escape")
                cp = self.hex4()
                if 0xD800 <= cp <= 0xDBFF:
                    if s[self.i : self.i + 2] != "\\u":
                        raise self.fail("unpaired surrogate escape")
                    self.i += 2
                    low = self.hex4()
                    if not 0xDC00 <= low <= 0xDFFF:
                        raise self.fail("unpaired surrogate escape")
                    cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00)
                elif 0xDC00 <= cp <= 0xDFFF:
                    raise self.fail("unpaired surrogate escape")
                if cp == 0:
                    raise self.fail("NUL in a string")
                out.append(chr(cp))
                continue
            if ord(c) < 0x20:
                raise self.fail("control character in a string")
            out.append(c)

    def number(self) -> int:
        s = self.s
        start = self.i
        i = start
        if i < len(s) and s[i] == "-":
            i += 1
        while i < len(s) and (s[i].isdigit() or s[i] in "+-.eE"):
            i += 1
        token = s[start:i]
        self.i = i
        if not token.isascii() or not token.isdigit():
            raise self.fail(f"number {token!r}: only integers without sign, fraction or exponent")
        if len(token) > 1 and token[0] == "0":
            raise self.fail(f"number {token!r} has a leading zero")
        if len(token) > 16 or int(token) > MAX_INT:
            raise self.fail(f"number {token!r} is larger than 2^53 - 1")
        return int(token)


def loads(text: str) -> Any:
    """Parse ``text`` with the rules of spec 10.7; raises :class:`JsonError`."""
    if not isinstance(text, str):
        raise JsonError("the policy must be text")
    for ch in text:
        if "\ud800" <= ch <= "\udfff":
            raise JsonError("the text is not valid UTF-8 (unpaired surrogate)")
    reader = _Reader(text)
    value = reader.value(0)
    reader.ws()
    if reader.i != len(text):
        raise reader.fail("unexpected text after the document")
    return value


__all__ = ["JsonError", "loads"]
