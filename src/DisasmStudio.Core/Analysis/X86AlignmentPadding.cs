using DisasmStudio.Core.Disasm;
using DisasmStudio.Core.Disasm.X86;
using DisasmStudio.Core.Formats;

namespace DisasmStudio.Core.Analysis;

internal static class X86AlignmentPadding
{
    private const int MaxPadding = 256;

    // Check the suffix of an unclaimed gap leading into code or the end of the section. A NOP-shaped
    // byte in the middle of a literal or relocation field is not evidence of alignment.
    internal static ulong FindStart(IBinaryImage image, CodeBitmap code, ulong start, ulong end, HashSet<ulong>? fixups)
    {
        int count = (int)Math.Min((ulong)MaxPadding, end - start);
        ulong window = end - (ulong)count;
        var bytes = image.ReadBytesAtVa(window, count);
        if (bytes.Length != count) return end;

        Span<bool> complete = stackalloc bool[MaxPadding + 1];
        complete[..count].Clear();
        complete[count] = true;
        int first = count;
        bool legacyAlignment = image.Bitness == 32 && (end & 0xF) == 0;
        for (int i = count - 1; i >= 0; i--)
        {
            var tail = bytes.AsSpan(i);
            ulong va = window + (ulong)i;
            int length = tail[0] == 0xCC ? 1 : NopLength(tail);
            if (length == 0 && legacyAlignment) length = LegacyLeaLength(tail);
            if (length == 0 && legacyAlignment && tail.Length < 16 && tail[0] is 0x05 or 0x8B
                && FollowsNearReturn(image, code, va))
                length = LegacyReturnFillLength(tail);
            if (length == 0 || !complete[i + length]) continue;
            if (fixups is not null && OverlapsFixup(fixups, va, length)) continue;
            complete[i] = true;
            first = i;
        }
        return count - first == 1 && (end & 3) != 0 ? end : window + (ulong)first;
    }

    // Byte selectors can end off alignment before another table of 32-bit pointers.
    // The caller has confirmed both adjacent tables and ruled out references into the gap.
    internal static bool IsSelectorTablePadding(IBinaryImage image, CodeBitmap code, ulong start, ulong end,
        HashSet<ulong>? fixups)
    {
        if (image.Bitness != 32 || end <= start || end - start >= 4 || (end & 3) != 0
            || code.NextCode(start, end) != end || fixups is not null && OverlapsFixup(fixups, start, (int)(end - start)))
            return false;

        var bytes = image.ReadBytesAtVa(start, (int)(end - start));
        if ((ulong)bytes.Length != end - start) return false;
        for (int offset = 0; offset < bytes.Length;)
        {
            int length = NopLength(bytes.AsSpan(offset));
            if (length == 0) return false;
            offset += length;
        }
        return true;
    }

    internal static ulong? LegacyRunEnd(IBinaryImage image, CodeBitmap code, ulong start, ulong limit,
        HashSet<ulong>? fixups, bool followsNearReturn)
    {
        ulong length = (16 - (start & 0xF)) & 0xF;
        ulong end = start + length;
        if (image.Bitness != 32 || length == 0 || end > limit || code.NextCode(start, end) != end
            || fixups is not null && OverlapsFixup(fixups, start, (int)length)) return null;
        var bytes = image.ReadBytesAtVa(start, (int)length);
        if (bytes.Length != (int)length) return null;
        int prefix = followsNearReturn ? LegacyReturnFillLength(bytes) : 0;
        for (int i = prefix; i < bytes.Length;)
        {
            int size = LegacyLeaLength(bytes.AsSpan(i));
            if (size == 0) return null;
            i += size;
        }
        return end;
    }

    internal static bool FollowsNearReturn(IBinaryImage image, CodeBitmap code, ulong va)
    {
        if (va == 0 || !code.IsInstructionStart(va - 1)) return false;
        int offset = image.VaToOffset(va - 1);
        return offset >= 0 && image.ReadByteAtOffset(offset) == 0xC3;
    }

    internal static bool FollowsLegacyReturnPadding(IBinaryImage image, CodeBitmap code, ulong va,
        HashSet<ulong>? fixups)
    {
        if ((va & 0xF) != 0 || va < 16) return false;
        for (ulong start = va - 15; start < va; start++)
            if (FollowsNearReturn(image, code, start)
                && LegacyRunEnd(image, code, start, va, fixups, true) == va) return true;
        return false;
    }

    // Legacy 16-byte alignment sequences can begin with a two- or five-byte
    // filler after RET. ADD changes flags when executed, so require the return.
    private static int LegacyReturnFillLength(ReadOnlySpan<byte> bytes) => bytes switch
    {
        [0x8B, 0xFF, ..] => 2,
        [0x05, 0, 0, 0, 0, ..] => 5,
        _ => 0,
    };

    // The legacy x86 encodings use the same register as both destination and base,
    // with a zero displacement and no index. They have no register or flag effect.
    private static int LegacyLeaLength(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < 3 || bytes[0] != 0x8D) return 0;
        int modRm = bytes[1];
        int register = modRm & 7;
        if (((modRm >> 3) & 7) != register) return 0;
        int offset = register == 4 ? 3 : 2;
        if (register == 4 && bytes[2] != 0x24) return 0;
        int displacement = (modRm >> 6) switch { 1 => 1, 2 => 4, _ => 0 };
        int end = offset + displacement;
        return displacement != 0 && end <= bytes.Length && bytes[offset..end].IndexOfAnyExcept((byte)0) < 0 ? end : 0;
    }

    // MSVC's x86 exception-handler entry can have two NOP bytes before the handler body.
    // Require its FuncInfo load and a tail jump to the imported frame handler, even for the
    // variant that checks a stack cookie first.
    internal static bool IsExceptionHandlerEntry(IBinaryImage image, Disassembler dis, ulong va)
    {
        var bytes = image.ReadBytesAtVa(va, 45);
        if (bytes.Length < 8 || bytes[0] != 0x90 || bytes[1] != 0x90) return false;

        int loadOffset = 2;
        if (bytes.Length >= 9 &&
            bytes.AsSpan(2, 7).SequenceEqual(new ReadOnlySpan<byte>([0x8B, 0x54, 0x24, 0x08, 0x8D, 0x42, 0x0C])))
        {
            loadOffset = 9;
            for (int check = 0; check < 2; check++)
            {
                int length = CookieCheckLength(bytes.AsSpan(loadOffset));
                if (length == 0) break;
                loadOffset += length;
            }
            if (loadOffset == 9) return false;
        }

        if (bytes.Length - loadOffset < 7 || bytes[loadOffset] != 0xB8 ||
            !image.IsMappedVa(BitConverter.ToUInt32(bytes, loadOffset + 1)) ||
            !dis.TryDecodeAt(va + (ulong)(loadOffset + 5), out var tail) || tail.Mnemonic != Mnemonic.Jmp)
            return false;

        if (FlowAnalysis.DirectBranchTarget(tail) is ulong target &&
            (!dis.TryDecodeAt(target, out tail) || tail.Mnemonic != Mnemonic.Jmp))
            return false;

        string? name = FlowAnalysis.ImportedBranchName(image, tail);
        return name?.TrimStart('_') is "CxxFrameHandler" or "CxxFrameHandler2" or "CxxFrameHandler3" or "CxxFrameHandler4";
    }

    private static int CookieCheckLength(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < 2 || bytes[0] != 0x8B) return 0;
        int loadLength = bytes[1] switch { 0x4A => 3, 0x8A => 6, _ => 0 };
        // mov ecx,[edx+disp8/32]; xor ecx,eax; call rel32
        return loadLength != 0 && bytes.Length >= loadLength + 7
            && bytes.Slice(loadLength, 3).SequenceEqual(new ReadOnlySpan<byte>([0x33, 0xC8, 0xE8]))
            ? loadLength + 7 : 0;
    }

    private static bool OverlapsFixup(HashSet<ulong> fixups, ulong va, int length)
    {
        // The current relocation evidence is PE32 HIGHLOW, so each relocated field is four bytes.
        ulong start = va >= 3 ? va - 3 : 0;
        for (ulong slot = start; slot < va + (ulong)length; slot++)
            if (fixups.Contains(slot)) return true;
        return false;
    }

    private static int NopLength(ReadOnlySpan<byte> bytes)
    {
        int i = 0;
        while (i < bytes.Length && i < 15 && bytes[i] is 0x66 or 0x2E) i++;
        if (i == bytes.Length || i == 15) return 0;
        if (bytes[i] == 0x90) return i + 1;
        var tail = bytes[i..];
        if (tail.Length < 3 || tail[0] != 0x0F || tail[1] != 0x1F) return 0;
        int size = tail[2] switch
        {
            0x00 => 3,
            0x40 => 4,
            0x44 => 5,
            0x80 => 7,
            0x84 => 8,
            _ => 0,
        };
        if (size == 0 || size > tail.Length || i + size > 15 ||
            tail[3..size].IndexOfAnyExcept((byte)0) >= 0) return 0;
        return i + size;
    }
}
