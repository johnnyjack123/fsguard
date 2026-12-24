namespace Fsguard;

/// <summary>
/// A compiled deny pattern (spec section 5): a strict gitignore subset matched case- and
/// normalization-insensitively on every platform with the folding of Appendix B.
/// </summary>
internal sealed class DenyPattern
{
    // One entry per pattern component; null marks a whole-component "**".
    private readonly Token[]?[] segments;

    public DenyPattern(string pattern)
    {
        if (string.IsNullOrEmpty(pattern))
        {
            throw new ArgumentException("deny patterns must be non-empty strings");
        }
        if (pattern.Contains('\0', StringComparison.Ordinal))
        {
            throw new ArgumentException("a deny pattern must not contain NUL");
        }
        if (pattern.StartsWith('!'))
        {
            throw new ArgumentException($"deny pattern '{pattern}': negation ('!') is not supported");
        }
        if (pattern.AsSpan().IndexOfAny("[]{}") >= 0)
        {
            throw new ArgumentException($"deny pattern '{pattern}': character classes and braces ('[', ']', '{{', '}}') are not supported");
        }
        Source = pattern;
        var p = pattern.Replace('\\', '/');
        var anchored = p.StartsWith('/');
        p = p.TrimEnd('/');
        var raw = p.Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (raw.Length == 0)
        {
            throw new ArgumentException($"deny pattern '{pattern}' has no component");
        }
        if (raw.Length > 1)
        {
            anchored = true;
        }
        foreach (var comp in raw)
        {
            if (comp is "." or "..")
            {
                throw new ArgumentException($"deny pattern '{pattern}': '.' and '..' components are not supported");
            }
        }
        Anchored = anchored;
        segments = raw.Select(s => s == "**" ? null : Compile(s)).ToArray();
    }

    public string Source { get; }

    public bool Anchored { get; }

    private readonly record struct Token(int Kind, int CodePoint)
    {
        public const int Literal = 0, Star = 1, Any = 2;
    }

    private static Token[] Compile(string seg)
    {
        // Literal runs are folded on their own; "*" and "?" stay wildcards ("**" inside a component
        // means "*").
        var tokens = new List<Token>();
        var literal = new System.Text.StringBuilder();
        void Flush()
        {
            if (literal.Length > 0)
            {
                foreach (var cp in UnicodeFold.FoldToCodePoints(literal.ToString()))
                {
                    tokens.Add(new Token(Token.Literal, cp));
                }
                literal.Clear();
            }
        }
        foreach (var ch in seg)
        {
            if (ch == '*')
            {
                Flush();
                if (tokens.Count == 0 || tokens[^1].Kind != Token.Star)
                {
                    tokens.Add(new Token(Token.Star, 0));
                }
            }
            else if (ch == '?')
            {
                Flush();
                tokens.Add(new Token(Token.Any, 0));
            }
            else
            {
                literal.Append(ch);
            }
        }
        Flush();
        return [.. tokens];
    }

    private static bool MatchComponent(Token[] tokens, int[] name)
    {
        int p = 0, n = 0, starP = -1, starN = 0;
        while (n < name.Length)
        {
            if (p < tokens.Length && tokens[p].Kind == Token.Star)
            {
                starP = p;
                starN = n;
                p++;
            }
            else if (p < tokens.Length && (tokens[p].Kind == Token.Any || (tokens[p].Kind == Token.Literal && tokens[p].CodePoint == name[n])))
            {
                p++;
                n++;
            }
            else if (starP >= 0)
            {
                starN++;
                p = starP + 1;
                n = starN;
            }
            else
            {
                return false;
            }
        }
        while (p < tokens.Length && tokens[p].Kind == Token.Star)
        {
            p++;
        }
        return p == tokens.Length;
    }

    /// <summary>Whether the relative path (already folded per component) is denied by this pattern.</summary>
    public bool Matches(FoldedPath rel)
    {
        var comps = rel.Folded;
        if (comps.Length == 0)
        {
            return false;
        }
        if (!Anchored)
        {
            var seg = segments[0];
            if (seg is null)
            {
                return true;
            }
            foreach (var c in comps)
            {
                if (MatchComponent(seg, c))
                {
                    return true;
                }
            }
            return false;
        }
        for (var k = 1; k <= comps.Length; k++)
        {
            if (Full(comps, k))
            {
                return true;
            }
        }
        return false;
    }

    private bool Full(int[][] comps, int count)
    {
        var memo = new Dictionary<(int, int), bool>();
        bool M(int i, int j)
        {
            if (memo.TryGetValue((i, j), out var cached))
            {
                return cached;
            }
            bool res;
            if (i == segments.Length)
            {
                res = j == count;
            }
            else if (segments[i] is not { } seg)
            {
                res = false;
                for (var k = j; k <= count && !res; k++)
                {
                    res = M(i + 1, k);
                }
            }
            else
            {
                res = j < count && MatchComponent(seg, comps[j]) && M(i + 1, j + 1);
            }
            memo[(i, j)] = res;
            return res;
        }
        return M(0, 0);
    }
}

/// <summary>Components of a relative path together with their folded code points.</summary>
internal sealed class FoldedPath
{
    public FoldedPath(IReadOnlyList<string> parts)
    {
        Parts = [.. parts];
        Folded = Parts.Select(UnicodeFold.FoldToCodePoints).ToArray();
    }

    private FoldedPath(string[] parts, int[][] folded)
    {
        Parts = parts;
        Folded = folded;
    }

    public string[] Parts { get; }

    public int[][] Folded { get; }

    public int Length => Parts.Length;

    public FoldedPath Slice(int start) => new(Parts[start..], Folded[start..]);

    public static FoldedPath Empty { get; } = new([], []);

    public FoldedPath Take(int count) => new(Parts[..count], Folded[..count]);

    public FoldedPath Append(IReadOnlyList<string> more) =>
        new([.. Parts, .. more], [.. Folded, .. more.Select(UnicodeFold.FoldToCodePoints)]);

    public FoldedPath Append(string name) => new([.. Parts, name], [.. Folded, UnicodeFold.FoldToCodePoints(name)]);

    public FoldedPath Concat(FoldedPath other) =>
        other.Length == 0 ? this : Length == 0 ? other : new([.. Parts, .. other.Parts], [.. Folded, .. other.Folded]);

    /// <summary>Whether the first <paramref name="count"/> components of both paths are leniently equal.</summary>
    public bool LeadingEquals(FoldedPath other, int count)
    {
        if (Length < count || other.Length < count)
        {
            return false;
        }
        for (var i = 0; i < count; i++)
        {
            if (!Folded[i].AsSpan().SequenceEqual(other.Folded[i]))
            {
                return false;
            }
        }
        return true;
    }
}
