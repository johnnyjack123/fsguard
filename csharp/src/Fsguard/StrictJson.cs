using System.Text;

namespace Fsguard;

/// <summary>A value of a policy document as read by <see cref="StrictJson"/>.</summary>
internal abstract class JNode
{
    public abstract string TypeName { get; }
}

internal sealed class JObject(List<KeyValuePair<string, JNode>> members) : JNode
{
    public List<KeyValuePair<string, JNode>> Members { get; } = members;

    public override string TypeName => "object";

    public JNode? Get(string key)
    {
        foreach (var (k, v) in Members)
        {
            if (k == key)
            {
                return v;
            }
        }
        return null;
    }
}

internal sealed class JArray(List<JNode> items) : JNode
{
    public List<JNode> Items { get; } = items;

    public override string TypeName => "array";
}

internal sealed class JString(string value) : JNode
{
    public string Value { get; } = value;

    public override string TypeName => "string";
}

/// <summary>A number with its literal text; the schema decides whether the spelling is allowed.</summary>
internal sealed class JNumber(string text) : JNode
{
    public string Text { get; } = text;

    public override string TypeName => "number";
}

internal sealed class JBool(bool value) : JNode
{
    public bool Value { get; } = value;

    public override string TypeName => "boolean";
}

internal sealed class JNull : JNode
{
    public static readonly JNull Instance = new();

    public override string TypeName => "null";
}

/// <summary>
/// A strict RFC 8259 reader for policy documents (spec 10.7): no byte order mark, no comments or
/// trailing commas, no duplicate keys, nesting of at most 64 levels, no NUL and no unpaired
/// surrogate escapes in strings. System.Text.Json accepts duplicate keys and cannot be told to
/// refuse them, which would let two readers of the same policy disagree.
/// </summary>
internal sealed class StrictJson
{
    public const int MaxDepth = 64;

    private readonly string text;
    private int pos;

    private StrictJson(string text)
    {
        this.text = text;
    }

    /// <summary>Parses a whole document; throws <see cref="PolicyInvalidException"/> on any deviation.</summary>
    public static JNode Parse(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        if (text.Length > 0 && text[0] == '\uFEFF')
        {
            throw new PolicyInvalidException("the policy must not start with a byte order mark");
        }
        var reader = new StrictJson(text);
        reader.SkipWhitespace();
        var value = reader.ReadValue(0);
        reader.SkipWhitespace();
        if (reader.pos != text.Length)
        {
            throw reader.Fail("unexpected text after the document");
        }
        return value;
    }

    /// <summary>Decodes policy file bytes: UTF-8 without a byte order mark and without invalid sequences.</summary>
    public static string DecodeUtf8(byte[] bytes)
    {
        if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF)
        {
            throw new PolicyInvalidException("the policy must not start with a byte order mark");
        }
        try
        {
            return new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true).GetString(bytes);
        }
        catch (DecoderFallbackException)
        {
            throw new PolicyInvalidException("the policy is not valid UTF-8");
        }
    }

    private PolicyInvalidException Fail(string what) => new($"invalid JSON at offset {pos}: {what}");

    private void SkipWhitespace()
    {
        while (pos < text.Length && text[pos] is ' ' or '\t' or '\n' or '\r')
        {
            pos++;
        }
    }

    private JNode ReadValue(int depth)
    {
        if (pos >= text.Length)
        {
            throw Fail("unexpected end");
        }
        switch (text[pos])
        {
            case '{':
                return ReadObject(depth + 1);
            case '[':
                return ReadArray(depth + 1);
            case '"':
                return new JString(ReadString());
            case 't':
                Expect("true");
                return new JBool(true);
            case 'f':
                Expect("false");
                return new JBool(false);
            case 'n':
                Expect("null");
                return JNull.Instance;
            default:
                return ReadNumber();
        }
    }

    private void Expect(string word)
    {
        if (string.CompareOrdinal(text, pos, word, 0, word.Length) != 0)
        {
            throw Fail("unexpected token");
        }
        pos += word.Length;
    }

    private JObject ReadObject(int depth)
    {
        if (depth > MaxDepth)
        {
            throw Fail($"nested deeper than {MaxDepth} levels");
        }
        pos++;
        var members = new List<KeyValuePair<string, JNode>>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        SkipWhitespace();
        if (pos < text.Length && text[pos] == '}')
        {
            pos++;
            return new JObject(members);
        }
        while (true)
        {
            SkipWhitespace();
            if (pos >= text.Length || text[pos] != '"')
            {
                throw Fail("expected a key");
            }
            var key = ReadString();
            if (!seen.Add(key))
            {
                throw Fail($"duplicate key '{key}'");
            }
            SkipWhitespace();
            if (pos >= text.Length || text[pos] != ':')
            {
                throw Fail("expected ':'");
            }
            pos++;
            SkipWhitespace();
            members.Add(new(key, ReadValue(depth)));
            SkipWhitespace();
            if (pos < text.Length && text[pos] == ',')
            {
                pos++;
                continue;
            }
            if (pos < text.Length && text[pos] == '}')
            {
                pos++;
                return new JObject(members);
            }
            throw Fail("expected ',' or '}'");
        }
    }

    private JArray ReadArray(int depth)
    {
        if (depth > MaxDepth)
        {
            throw Fail($"nested deeper than {MaxDepth} levels");
        }
        pos++;
        var items = new List<JNode>();
        SkipWhitespace();
        if (pos < text.Length && text[pos] == ']')
        {
            pos++;
            return new JArray(items);
        }
        while (true)
        {
            SkipWhitespace();
            items.Add(ReadValue(depth));
            SkipWhitespace();
            if (pos < text.Length && text[pos] == ',')
            {
                pos++;
                continue;
            }
            if (pos < text.Length && text[pos] == ']')
            {
                pos++;
                return new JArray(items);
            }
            throw Fail("expected ',' or ']'");
        }
    }

    private string ReadString()
    {
        pos++;
        var sb = new StringBuilder();
        while (true)
        {
            if (pos >= text.Length)
            {
                throw Fail("unterminated string");
            }
            var c = text[pos++];
            if (c == '"')
            {
                break;
            }
            if (c < 0x20)
            {
                throw Fail("control character in a string");
            }
            if (c != '\\')
            {
                if (char.IsSurrogate(c))
                {
                    // A raw surrogate can only come from a .NET string that is not valid UTF-16.
                    if (char.IsHighSurrogate(c) && pos < text.Length && char.IsLowSurrogate(text[pos]))
                    {
                        sb.Append(c).Append(text[pos++]);
                        continue;
                    }
                    throw Fail("unpaired surrogate in a string");
                }
                sb.Append(c);
                continue;
            }
            if (pos >= text.Length)
            {
                throw Fail("unterminated escape");
            }
            var e = text[pos++];
            switch (e)
            {
                case '"': sb.Append('"'); break;
                case '\\': sb.Append('\\'); break;
                case '/': sb.Append('/'); break;
                case 'b': sb.Append('\b'); break;
                case 'f': sb.Append('\f'); break;
                case 'n': sb.Append('\n'); break;
                case 'r': sb.Append('\r'); break;
                case 't': sb.Append('\t'); break;
                case 'u':
                    var unit = ReadHex4();
                    if (char.IsHighSurrogate(unit))
                    {
                        if (pos + 6 <= text.Length && text[pos] == '\\' && text[pos + 1] == 'u')
                        {
                            pos += 2;
                            var low = ReadHex4();
                            if (!char.IsLowSurrogate(low))
                            {
                                throw Fail("unpaired surrogate escape");
                            }
                            sb.Append(unit).Append(low);
                            break;
                        }
                        throw Fail("unpaired surrogate escape");
                    }
                    if (char.IsLowSurrogate(unit))
                    {
                        throw Fail("unpaired surrogate escape");
                    }
                    sb.Append(unit);
                    break;
                default:
                    throw Fail("invalid escape");
            }
        }
        var value = sb.ToString();
        if (value.Contains('\0', StringComparison.Ordinal))
        {
            throw Fail("NUL in a string");
        }
        return value;
    }

    private char ReadHex4()
    {
        if (pos + 4 > text.Length)
        {
            throw Fail("short \\u escape");
        }
        var v = 0;
        for (var i = 0; i < 4; i++)
        {
            var h = text[pos++];
            v <<= 4;
            v |= h switch
            {
                >= '0' and <= '9' => h - '0',
                >= 'a' and <= 'f' => h - 'a' + 10,
                >= 'A' and <= 'F' => h - 'A' + 10,
                _ => throw Fail("invalid \\u escape"),
            };
        }
        return (char)v;
    }

    private JNumber ReadNumber()
    {
        // RFC 8259: -? (0 | [1-9][0-9]*) (. [0-9]+)? ([eE] [+-]? [0-9]+)?
        var start = pos;
        if (pos < text.Length && text[pos] == '-')
        {
            pos++;
        }
        if (pos >= text.Length)
        {
            throw Fail("unexpected end in a number");
        }
        if (text[pos] == '0')
        {
            pos++;
        }
        else if (text[pos] is >= '1' and <= '9')
        {
            while (pos < text.Length && char.IsAsciiDigit(text[pos]))
            {
                pos++;
            }
        }
        else
        {
            throw Fail("unexpected token");
        }
        if (pos < text.Length && text[pos] == '.')
        {
            pos++;
            if (pos >= text.Length || !char.IsAsciiDigit(text[pos]))
            {
                throw Fail("digits expected after '.'");
            }
            while (pos < text.Length && char.IsAsciiDigit(text[pos]))
            {
                pos++;
            }
        }
        if (pos < text.Length && text[pos] is 'e' or 'E')
        {
            pos++;
            if (pos < text.Length && text[pos] is '+' or '-')
            {
                pos++;
            }
            if (pos >= text.Length || !char.IsAsciiDigit(text[pos]))
            {
                throw Fail("digits expected in the exponent");
            }
            while (pos < text.Length && char.IsAsciiDigit(text[pos]))
            {
                pos++;
            }
        }
        return new JNumber(text[start..pos]);
    }

    /// <summary>
    /// The value of a schema integer: written as <c>0</c> or a digit 1–9 followed by digits, at most
    /// 2^53 − 1, so that every JSON reader (also JavaScript's doubles) reads the same value.
    /// </summary>
    public static bool TryInteger(JNode node, out long value)
    {
        value = 0;
        if (node is not JNumber n)
        {
            return false;
        }
        var t = n.Text;
        if (t.Length == 0 || t.Length > 16 || (t[0] == '0' && t.Length > 1))
        {
            return false;
        }
        foreach (var c in t)
        {
            if (!char.IsAsciiDigit(c))
            {
                return false;
            }
        }
        value = long.Parse(t, System.Globalization.CultureInfo.InvariantCulture);
        return value <= (1L << 53) - 1;
    }
}
