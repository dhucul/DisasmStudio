using System.Buffers.Binary;
using System.Globalization;

namespace DisasmStudio.Core.Analysis.Signatures;

/// <summary>One entry-point pattern from a Hex-Rays FLAIR .pat file.</summary>
internal sealed record FlirtPattern(string Name, int Bits, byte[] Head, bool[] HeadMask,
    int CrcLength, ushort Crc, byte[] Tail, bool[] TailMask, (int Offset, string Name)[] References)
{
    internal const int HeadSize = 32;
    internal int ReadLength => CrcLength == 0 && Tail.Length == 0 ? Head.Length : HeadSize + CrcLength + Tail.Length;

    internal bool HeadMatches(ReadOnlySpan<byte> bytes) => MatchesMasked(Head, HeadMask, bytes);

    internal bool BodyMatches(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < ReadLength) return false;
        if (CrcLength > 0 && ComputeCrc(bytes.Slice(HeadSize, CrcLength)) != Crc) return false;
        return Tail.Length == 0 || MatchesMasked(Tail, TailMask, bytes[(HeadSize + CrcLength)..]);
    }

    private static bool MatchesMasked(byte[] pattern, bool[] mask, ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < pattern.Length) return false;
        for (int i = 0; i < pattern.Length; i++)
            if (mask[i] && bytes[i] != pattern[i]) return false;
        return true;
    }

    private static ushort ComputeCrc(ReadOnlySpan<byte> bytes)
    {
        // CRC-16/X-25. FLAIR stores the low byte first in the hexadecimal field.
        int crc = 0xFFFF;
        foreach (byte value in bytes)
        {
            crc ^= value;
            for (int bit = 0; bit < 8; bit++)
                crc = (crc >> 1) ^ ((crc & 1) != 0 ? 0x8408 : 0);
        }
        return BinaryPrimitives.ReverseEndianness((ushort)~crc);
    }

    internal static FlirtPattern? Parse(string line, int bits)
    {
        string[] parts = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 6 || parts[0].Length != HeadSize * 2 || parts[1].Length != 2 || parts[2].Length != 4
            || !TryHex(parts[1], out int crcLength) || !TryHex(parts[2], out int crc)
            || !TryHex(parts[3], out int moduleLength) || moduleLength is < 4 or > ushort.MaxValue
            || crcLength > Math.Max(0, moduleLength - HeadSize)
            || Signature.ParsePattern(parts[0]) is not var (head, mask)) return null;

        int headLength = Math.Min(moduleLength, HeadSize);
        if (mask.AsSpan(headLength).Contains(true)) return null;
        head = head[..headLength];
        mask = mask[..headLength];
        string? name = null;
        byte[] tail = [];
        bool[] tailMask = [];
        var references = new List<(int Offset, string Name)>();
        for (int i = 4; i < parts.Length; i++)
        {
            string token = parts[i];
            if (token[0] is ':' or '^')
            {
                bool local = token[0] == ':' && token.EndsWith('@');
                if (!TryHex(token.AsSpan(1, token.Length - 1 - (local ? 1 : 0)), out int offset)
                    || (uint)offset >= (uint)moduleLength || i + 1 >= parts.Length) return null;
                string symbol = parts[++i];
                if (symbol[0] is ':' or '^') return null;
                if (token[0] == '^') references.Add((offset, symbol));
                else if (offset == 0)
                {
                    if (name is not null && name != symbol) return null;
                    name = symbol;
                }
            }
            else
            {
                if (i != parts.Length - 1 || Signature.ParsePattern(token) is not var (values, fixedBytes)
                    || HeadSize + crcLength + values.Length > moduleLength) return null;
                (tail, tailMask) = (values, fixedBytes);
            }
        }
        int fixedCount = mask.Count(value => value);
        if (name is null || fixedCount == 0
            || references.Count == 0 && fixedCount + tailMask.Count(value => value) + Math.Min(crcLength, 2) < 4) return null;
        return new(name, bits, head, mask, crcLength, (ushort)crc, tail, tailMask, references.ToArray());

        static bool TryHex(ReadOnlySpan<char> value, out int number) =>
            int.TryParse(value, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out number);
    }
}
