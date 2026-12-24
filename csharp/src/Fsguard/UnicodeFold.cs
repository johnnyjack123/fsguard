using System.Text;

namespace Fsguard;

/// <summary>
/// The folding of spec Appendix B, <c>fold(s) = NFC(simple_case_fold(NFC(s)))</c>, computed only
/// from the pinned Unicode 15.1.0 tables in <see cref="UnicodeTables"/>. .NET's own normalization
/// and casing follow the runtime's ICU or NLS version (and are disabled by invariant globalization),
/// so the same policy would mean different things on different machines.
/// </summary>
internal static class UnicodeFold
{
    // Unicode 15.1.0, section 3.12 (conjoining jamo behaviour).
    private const int SBase = 0xAC00, LBase = 0x1100, VBase = 0x1161, TBase = 0x11A7;
    private const int LCount = 19, VCount = 21, TCount = 28;
    private const int NCount = VCount * TCount;
    private const int SCount = LCount * NCount;

    /// <summary>The folded form of <paramref name="s"/>; unpaired surrogates stay unchanged.</summary>
    public static string Fold(string s)
    {
        if (IsAscii(s))
        {
            return AsciiLower(s);
        }
        return FromCodePoints(FoldCodePoints(ToCodePoints(s)));
    }

    /// <summary>The folded code points of <paramref name="s"/>, for matching <c>?</c> against one code point.</summary>
    public static int[] FoldToCodePoints(string s) =>
        IsAscii(s) ? ToCodePoints(AsciiLower(s)) : FoldCodePoints(ToCodePoints(s));

    /// <summary>Normalization Form C with the pinned data.</summary>
    public static string Nfc(string s) => IsAscii(s) ? s : FromCodePoints(Compose(Decompose(ToCodePoints(s))));

    /// <summary>Normalization Form D with the pinned data.</summary>
    public static string Nfd(string s) => IsAscii(s) ? s : FromCodePoints(Decompose(ToCodePoints(s)));

    /// <summary>Whether two names are equal after folding (the lenient comparison of spec 4.4).</summary>
    public static bool LenientEquals(string a, string b) => string.Equals(a, b, StringComparison.Ordinal) || Fold(a) == Fold(b);

    private static int[] FoldCodePoints(int[] cps)
    {
        var nfc = Compose(Decompose(cps));
        for (var i = 0; i < nfc.Length; i++)
        {
            nfc[i] = SimpleFold(nfc[i]);
        }
        return Compose(Decompose(nfc));
    }

    private static bool IsAscii(string s)
    {
        foreach (var c in s)
        {
            if (c >= 0x80)
            {
                return false;
            }
        }
        return true;
    }

    private static string AsciiLower(string s)
    {
        var needs = false;
        foreach (var c in s)
        {
            if (c is >= 'A' and <= 'Z')
            {
                needs = true;
                break;
            }
        }
        if (!needs)
        {
            return s;
        }
        return string.Create(s.Length, s, static (span, src) =>
        {
            for (var i = 0; i < src.Length; i++)
            {
                var c = src[i];
                span[i] = c is >= 'A' and <= 'Z' ? (char)(c + 32) : c;
            }
        });
    }

    /// <summary>Code points of a UTF-16 string; an unpaired surrogate is one code point of its own value.</summary>
    internal static int[] ToCodePoints(string s)
    {
        var list = new List<int>(s.Length);
        for (var i = 0; i < s.Length; i++)
        {
            var c = s[i];
            if (char.IsHighSurrogate(c) && i + 1 < s.Length && char.IsLowSurrogate(s[i + 1]))
            {
                list.Add(char.ConvertToUtf32(c, s[i + 1]));
                i++;
            }
            else
            {
                list.Add(c);
            }
        }
        return [.. list];
    }

    internal static string FromCodePoints(IReadOnlyList<int> cps)
    {
        var sb = new StringBuilder(cps.Count);
        foreach (var cp in cps)
        {
            if (cp >= 0x10000)
            {
                sb.Append(char.ConvertFromUtf32(cp));
            }
            else
            {
                sb.Append((char)cp);
            }
        }
        return sb.ToString();
    }

    private static int SimpleFold(int cp)
    {
        if (cp < 0x80)
        {
            return cp is >= 'A' and <= 'Z' ? cp + 32 : cp;
        }
        var i = UnicodeTables.FoldFrom.BinarySearch(cp);
        return i >= 0 ? UnicodeTables.FoldTo[i] : cp;
    }

    private static int Ccc(int cp)
    {
        if (cp < 0x300)
        {
            return 0;
        }
        var i = UnicodeTables.CccCodePoints.BinarySearch(cp);
        return i >= 0 ? UnicodeTables.CccClasses[i] : 0;
    }

    private static void DecomposeOne(int cp, List<int> output)
    {
        var sIndex = cp - SBase;
        if (sIndex is >= 0 and < SCount)
        {
            output.Add(LBase + (sIndex / NCount));
            output.Add(VBase + (sIndex % NCount / TCount));
            if (sIndex % TCount != 0)
            {
                output.Add(TBase + (sIndex % TCount));
            }
            return;
        }
        var i = cp < 0xC0 ? -1 : UnicodeTables.DecompCodePoints.BinarySearch(cp);
        if (i < 0)
        {
            output.Add(cp);
            return;
        }
        DecomposeOne(UnicodeTables.DecompFirst[i], output);
        var second = UnicodeTables.DecompSecond[i];
        if (second != 0)
        {
            output.Add(second);
        }
    }

    /// <summary>Canonical decomposition followed by canonical ordering (NFD).</summary>
    private static int[] Decompose(int[] cps)
    {
        var output = new List<int>(cps.Length + 4);
        foreach (var cp in cps)
        {
            DecomposeOne(cp, output);
        }
        var arr = output.ToArray();

        // Canonical ordering: a stable sort of every run of non-starters by combining class.
        var start = 0;
        while (start < arr.Length)
        {
            if (Ccc(arr[start]) == 0)
            {
                start++;
                continue;
            }
            var end = start;
            while (end < arr.Length && Ccc(arr[end]) != 0)
            {
                end++;
            }
            for (var i = start + 1; i < end; i++)
            {
                var value = arr[i];
                var cls = Ccc(value);
                var j = i - 1;
                while (j >= start && Ccc(arr[j]) > cls)
                {
                    arr[j + 1] = arr[j];
                    j--;
                }
                arr[j + 1] = value;
            }
            start = end;
        }
        return arr;
    }

    private static int ComposePair(int first, int second)
    {
        var lIndex = first - LBase;
        if (lIndex is >= 0 and < LCount)
        {
            var vIndex = second - VBase;
            return vIndex is >= 0 and < VCount ? SBase + (((lIndex * VCount) + vIndex) * TCount) : -1;
        }
        var sIndex = first - SBase;
        if (sIndex is >= 0 and < SCount && sIndex % TCount == 0)
        {
            // TBase itself is not a trailing consonant; valid ones are TBase + 1 .. TBase + 27.
            var tIndex = second - TBase;
            return tIndex is > 0 and < TCount ? first + tIndex : -1;
        }
        var firsts = UnicodeTables.ComposeFirst;
        var seconds = UnicodeTables.ComposeSecond;
        int lo = 0, hi = firsts.Length - 1;
        while (lo <= hi)
        {
            var mid = lo + ((hi - lo) >> 1);
            var cmp = firsts[mid] != first ? firsts[mid].CompareTo(first) : seconds[mid].CompareTo(second);
            if (cmp == 0)
            {
                return UnicodeTables.ComposeResult[mid];
            }
            if (cmp < 0)
            {
                lo = mid + 1;
            }
            else
            {
                hi = mid - 1;
            }
        }
        return -1;
    }

    /// <summary>Canonical composition of a decomposed, ordered sequence (UAX #15).</summary>
    private static int[] Compose(int[] cps)
    {
        if (cps.Length == 0)
        {
            return cps;
        }
        var output = new List<int>(cps.Length) { cps[0] };
        var starter = 0;

        // A string that starts with a non-starter has no starter to compose with until the next
        // one; 256 is above every combining class, so nothing counts as unblocked.
        var lastClass = Ccc(cps[0]) != 0 ? 256 : 0;
        for (var i = 1; i < cps.Length; i++)
        {
            var cp = cps[i];
            var cls = Ccc(cp);
            if (lastClass < cls || lastClass == 0)
            {
                var composite = ComposePair(output[starter], cp);
                if (composite >= 0)
                {
                    output[starter] = composite;
                    continue;
                }
            }
            if (cls == 0)
            {
                starter = output.Count;
            }
            lastClass = cls;
            output.Add(cp);
        }
        return [.. output];
    }
}
