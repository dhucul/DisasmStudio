using System.Text;
using DisasmStudio.Core.Formats;

namespace DisasmStudio.Core.Analysis;

/// <summary>
/// Byte / hex-pattern / text search over an <see cref="IBinaryImage"/>. A hex pattern (with optional
/// <c>??</c> wildcards) or an ASCII / UTF-16LE string is parsed into a pattern + mask, then the image's
/// VA space is streamed in overlapping windows through <see cref="IBinaryImage.ReadVa"/> — so a match that
/// straddles a window boundary is still found and huge memory-mapped files stay cheap (only touched pages
/// fault in). Unmapped gaps between sections are skipped using <c>ReadVa</c>'s returned contiguous count.
/// </summary>
public static class ByteSearch
{
    private const int ChunkSize = 1 << 16;   // 64 KiB scan window

    private static readonly Encoding NarrowEncoding = Encoding.GetEncoding(28591,
        EncoderFallback.ReplacementFallback, DecoderFallback.ReplacementFallback);

    /// <summary>Parse "48 8B ?? 05" / "488B05" / "48-8b-05" into bytes + a mask (mask[i]==false ⇒ the byte is
    /// a wildcard). A wildcard byte is written as <c>??</c>. Separators (space, tab, comma, '-', ':') are
    /// ignored. Returns false on an invalid nibble, an odd number of hex digits, or an all-wildcard pattern
    /// (which would match everywhere).</summary>
    public static bool TryParseHex(string text, out byte[] pattern, out bool[] mask)
    {
        pattern = [];
        mask = [];
        if (string.IsNullOrWhiteSpace(text)) return false;

        var sb = new StringBuilder(text.Length);
        foreach (char c in text)
            if (c is not (' ' or '\t' or ',' or '-' or ':')) sb.Append(c);
        string s = sb.ToString();
        if (s.Length == 0 || (s.Length & 1) != 0) return false;   // need whole bytes

        int n = s.Length / 2;
        var p = new byte[n];
        var m = new bool[n];
        bool anyFixed = false;
        for (int i = 0; i < n; i++)
        {
            char a = s[2 * i], b = s[2 * i + 1];
            if (a == '?' && b == '?') { p[i] = 0; m[i] = false; continue; }   // whole-byte wildcard
            int hi = HexVal(a), lo = HexVal(b);
            if (hi < 0 || lo < 0) return false;   // invalid digit or a half-wildcard byte ("4?")
            p[i] = (byte)((hi << 4) | lo);
            m[i] = true;
            anyFixed = true;
        }
        if (!anyFixed) return false;   // all wildcards ⇒ matches everywhere

        pattern = p;
        mask = m;
        return true;
    }

    /// <summary>Encode <paramref name="text"/> as ASCII/Latin-1 bytes (<paramref name="wide"/>=false) or
    /// UTF-16LE bytes (<paramref name="wide"/>=true). The returned pattern has no wildcards.</summary>
    public static byte[] ParseText(string text, bool wide)
    {
        if (string.IsNullOrEmpty(text)) return [];
        if (wide) return Encoding.Unicode.GetBytes(text);   // UTF-16LE, as stored in most Windows binaries
        return NarrowEncoding.GetBytes(text);
    }

    /// <summary>Find the first match at/after <paramref name="start"/> (forward) or at/before it (backward),
    /// wrapping around the image once. Returns the match's start VA, or null if the pattern occurs nowhere.
    /// <paramref name="mask"/> may be null (every byte significant).</summary>
    public static ulong? Find(IBinaryImage img, ulong start, byte[] pattern, bool[]? mask,
                              bool forward, CancellationToken token = default)
    {
        if (pattern.Length == 0) return null;
        if (mask is not null && mask.Length != pattern.Length)
            throw new ArgumentException("Mask length must equal pattern length.", nameof(mask));
        ulong min = img.MinVa, max = img.MaxVa;
        if (max < min || (ulong)pattern.Length > max - min) return null;
        ulong lastStart = max - (ulong)pattern.Length;
        if (start < min) start = forward ? min : lastStart;
        if (start > lastStart) start = forward ? min : lastStart;

        ulong first = forward ? start : min;
        ulong last = forward ? lastStart : start;
        if (token.IsCancellationRequested) return null;
        // Bound the extra prefix-table storage to 4 MiB. Larger needles use the window matcher.
        bool usePrefixTable = pattern.Length <= 1 << 20 && (mask is null || Array.IndexOf(mask, false) < 0);
        int[]? prefix = null;
        if (usePrefixTable)
        {
            prefix = new int[pattern.Length];
            for (int i = 1, matched = 0; i < pattern.Length; i++)
            {
                if ((i & 4095) == 0 && token.IsCancellationRequested) return null;
                while (matched > 0 && pattern[matched] != pattern[i]) matched = prefix[matched - 1];
                if (pattern[matched] == pattern[i]) matched++;
                prefix[i] = matched;
            }
        }
        ulong windowLength = (ulong)ChunkSize + (usePrefixTable ? 0UL : (ulong)pattern.Length - 1);
        var buffer = new byte[(int)Math.Min(max - min, Math.Min((ulong)Array.MaxLength, windowLength))];
        var hit = Scan(first, last);
        if (hit.HasValue || token.IsCancellationRequested) return hit;
        if (forward) return start > min ? Scan(min, start - 1) : null;
        return start < lastStart ? Scan(start + 1, lastStart) : null;

        ulong? Scan(ulong from, ulong through)
        {
            ulong end = through + (ulong)pattern.Length;
            ulong pos = from;
            int retained = 0, matched = 0;
            ulong? latest = null;
            while (pos < end)
            {
                if (token.IsCancellationRequested) return null;
                int want = (int)Math.Min((ulong)(buffer.Length - retained), end - pos);
                int read = img.ReadVa(pos, buffer.AsSpan(retained, want));
                if (read == 0)
                {
                    ulong next = end;
                    if (img.HeaderRegion is { } header && header.StartVa > pos)
                        next = Math.Min(next, header.StartVa);
                    foreach (var section in img.Sections)
                        if (section.StartVa > pos) next = Math.Min(next, section.StartVa);
                    pos = next;
                    matched = 0;
                    retained = 0;
                    continue;
                }
                if (prefix is not null)
                {
                    for (int i = 0; i < read; i++)
                    {
                        if ((i & 4095) == 0 && token.IsCancellationRequested) return null;
                        while (matched > 0 && pattern[matched] != buffer[i]) matched = prefix[matched - 1];
                        if (pattern[matched] == buffer[i]) matched++;
                        if (matched != pattern.Length) continue;
                        latest = pos + (ulong)i - (ulong)(pattern.Length - 1);
                        if (forward) return latest;
                        matched = prefix[matched - 1];
                    }
                    pos += (ulong)read;
                    continue;
                }
                int count = retained + read;
                ulong baseVa = pos - (ulong)retained;
                for (int i = 0; i <= count - pattern.Length; i++)
                {
                    if ((i & 255) == 0 && token.IsCancellationRequested) return null;
                    if (!Matches(buffer, i, pattern, mask, token)) continue;
                    latest = baseVa + (ulong)i;
                    if (forward) return latest;
                }
                pos += (ulong)read;
                retained = Math.Min(count, pattern.Length - 1);
                Array.Copy(buffer, count - retained, buffer, 0, retained);
            }
            return latest;
        }
    }

    private static bool Matches(byte[] buf, int off, byte[] pat, bool[]? mask, CancellationToken token)
    {
        for (int i = 0; i < pat.Length; i++)
        {
            if ((i & 4095) == 0 && token.IsCancellationRequested) return false;
            if ((mask is null || mask[i]) && buf[off + i] != pat[i]) return false;
        }
        return true;
    }

    private static int HexVal(char c) => c switch
    {
        >= '0' and <= '9' => c - '0',
        >= 'a' and <= 'f' => c - 'a' + 10,
        >= 'A' and <= 'F' => c - 'A' + 10,
        _ => -1,
    };
}
