using System.Buffers.Binary;
using System.Numerics;

namespace DisasmStudio.Core.IL;

public enum IntegerIntrinsic
{
    ByteSwap, PopCount, CountLeadingZeros, CountTrailingZeros, ParityEven,
    ExtractBits, ZeroHighBits, DepositBits, ExtractMaskedBits, Crc32C,
    UnsignedProductHigh, SignedProductHigh, UnsignedWideQuotient, UnsignedWideRemainder,
    SignedWideQuotient, SignedWideRemainder, ShiftLeftDouble, ShiftRightDouble,
    RotateLeftCarry, RotateRightCarry, CarryAfterRotateLeft, CarryAfterRotateRight,
}

internal static partial class IntegerSemantics
{
    public static string IntrinsicName(IntegerIntrinsic op, int width) => op switch
    {
        IntegerIntrinsic.ByteSwap => $"__x86_bswap{width * 8}",
        IntegerIntrinsic.CountLeadingZeros => $"__x86_lzcnt{width * 8}",
        IntegerIntrinsic.CountTrailingZeros => $"__x86_tzcnt{width * 8}",
        _ => $"__x86_{op.ToString().ToLowerInvariant()}{width * 8}",
    };

    internal static bool TryIntrinsic(IntegerIntrinsic op, int width, ReadOnlySpan<long> args, out long value)
    {
        value = 0;
        if (width is not (1 or 2 or 4 or 8)) return false;
        int bits = width * 8;
        ulong a = (ulong)Mask(args[0], width);
        ulong b = args.Length > 1 ? (ulong)Mask(args[1], width) : 0;
        ulong c = args.Length > 2 ? (ulong)Mask(args[2], width) : 0;
        ulong result;
        switch (op)
        {
            case IntegerIntrinsic.ByteSwap:
                result = width switch
                {
                    2 => BinaryPrimitives.ReverseEndianness((ushort)a),
                    4 => BinaryPrimitives.ReverseEndianness((uint)a),
                    8 => BinaryPrimitives.ReverseEndianness(a),
                    _ => a,
                };
                break;
            case IntegerIntrinsic.PopCount: result = (uint)BitOperations.PopCount(a); break;
            case IntegerIntrinsic.CountLeadingZeros: result = (uint)(BitOperations.LeadingZeroCount(a) - (64 - bits)); break;
            case IntegerIntrinsic.CountTrailingZeros: result = (uint)Math.Min(bits, BitOperations.TrailingZeroCount(a)); break;
            case IntegerIntrinsic.ParityEven: result = (uint)(1 ^ (BitOperations.PopCount((uint)(byte)a) & 1)); break;
            case IntegerIntrinsic.ExtractBits:
            {
                int start = (byte)b;
                int length = Math.Min((byte)(b >> 8), bits - start);
                result = length <= 0 ? 0 : (a >> start) & LowMask(length);
                break;
            }
            case IntegerIntrinsic.ZeroHighBits:
                result = a & LowMask(Math.Min((byte)b, bits));
                break;
            case IntegerIntrinsic.DepositBits:
            case IntegerIntrinsic.ExtractMaskedBits:
                result = PermuteBits(a, b, op == IntegerIntrinsic.DepositBits);
                break;
            case IntegerIntrinsic.Crc32C:
                result = AccumulateCrc32C((uint)a, (ulong)args[1], (int)c);
                break;
            case IntegerIntrinsic.UnsignedProductHigh:
                result = (ulong)(((UInt128)a * b) >> bits);
                break;
            case IntegerIntrinsic.SignedProductHigh:
                result = (ulong)(((Int128)SignExtend((long)a, width) * SignExtend((long)b, width)) >> bits);
                break;
            case IntegerIntrinsic.UnsignedWideQuotient:
            case IntegerIntrinsic.UnsignedWideRemainder:
            case IntegerIntrinsic.SignedWideQuotient:
            case IntegerIntrinsic.SignedWideRemainder:
                if (!TryDivideWide(op, width, a, b, c, out result)) return false;
                break;
            case IntegerIntrinsic.ShiftLeftDouble:
            case IntegerIntrinsic.ShiftRightDouble:
            {
                int count = (int)(c & (width == 8 ? 63u : 31u));
                if (count > bits) return false;
                if (count == 0) { result = a; break; }
                result = op == IntegerIntrinsic.ShiftLeftDouble
                    ? (ulong)((((UInt128)a << bits) | b) << count >> bits)
                    : (ulong)((((UInt128)b << bits) | a) >> count);
                break;
            }
            case IntegerIntrinsic.RotateLeftCarry:
            case IntegerIntrinsic.RotateRightCarry:
            case IntegerIntrinsic.CarryAfterRotateLeft:
            case IntegerIntrinsic.CarryAfterRotateRight:
            {
                int total = bits + 1;
                int count = (int)(b & (width == 8 ? 63u : 31u)) % total;
                bool left = op is IntegerIntrinsic.RotateLeftCarry or IntegerIntrinsic.CarryAfterRotateLeft;
                UInt128 packed = ((UInt128)a << 1) | (c & 1);
                UInt128 rotated = count == 0 ? packed : left
                    ? (packed << count) | (packed >> (total - count))
                    : (packed >> count) | (packed << (total - count));
                result = op is IntegerIntrinsic.CarryAfterRotateLeft or IntegerIntrinsic.CarryAfterRotateRight
                    ? (ulong)rotated & 1 : (ulong)(rotated >> 1);
                break;
            }
            default: return false;
        }
        value = Mask((long)result, width);
        return true;
    }

    private static ulong LowMask(int bits) => bits >= 64 ? ulong.MaxValue : (1UL << bits) - 1;

    private static ulong PermuteBits(ulong source, ulong mask, bool deposit)
    {
        ulong result = 0;
        for (int i = 0; mask != 0; i++)
        {
            int bit = BitOperations.TrailingZeroCount(mask);
            result |= deposit ? ((source >> i) & 1) << bit : ((source >> bit) & 1) << i;
            mask &= mask - 1;
        }
        return result;
    }

    private static uint AccumulateCrc32C(uint crc, ulong input, int width)
    {
        for (int i = 0; i < width; i++)
        {
            crc ^= (byte)(input >> (8 * i));
            for (int bit = 0; bit < 8; bit++)
                crc = (crc >> 1) ^ ((crc & 1) != 0 ? 0x82F63B78u : 0u);
        }
        return crc;
    }

    private static bool TryDivideWide(IntegerIntrinsic op, int width, ulong high, ulong low, ulong divisor, out ulong result)
    {
        result = 0;
        if (divisor == 0) return false;
        int bits = width * 8;
        if (op is IntegerIntrinsic.UnsignedWideQuotient or IntegerIntrinsic.UnsignedWideRemainder)
        {
            UInt128 dividend = ((UInt128)high << bits) | low;
            UInt128 quotient = dividend / divisor;
            if (quotient > LowMask(bits)) return false;
            result = (ulong)(op == IntegerIntrinsic.UnsignedWideQuotient ? quotient : dividend % divisor);
            return true;
        }

        Int128 signedDividend = ((Int128)SignExtend((long)high, width) << bits) | (Int128)low;
        long signedDivisor = SignExtend((long)divisor, width);
        if (signedDivisor == -1 && signedDividend == Int128.MinValue) return false;
        Int128 signedQuotient = signedDividend / signedDivisor;
        Int128 limit = (Int128)1 << (bits - 1);
        if (signedQuotient < -limit || signedQuotient >= limit) return false;
        result = (ulong)(op == IntegerIntrinsic.SignedWideQuotient ? signedQuotient : signedDividend % signedDivisor);
        return true;
    }
}
