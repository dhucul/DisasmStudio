namespace DisasmStudio.Core.Disasm.X86;

internal struct InstructionCursor(CodeReader reader)
{
    public int Length;
    public bool Failed;

    public readonly int Peek() => Length < Decoder.MaxInstructionLength ? reader.Peek(Length) : -1;

    public int Read()
    {
        int next = Peek();
        if (next < 0)
        {
            Failed = true;
            return 0;
        }
        Length++;
        return next;
    }

    public ulong Read(int size)
    {
        ulong result = 0;
        for (int i = 0; i < size; i++) result |= (ulong)Read() << (i * 8);
        return result;
    }
}

internal struct InstructionPrefix
{
    public int Family, Map, EncodedPrefix, Rep, W, Rex, VectorLength, V, Reg, Rm, Index, Mask;
    public int EvexP2, EvexDefaultFlags;
    public bool Rex2, OperandOverride, AddressOverride, Lock, BroadcastOrRounding, Zeroing;
    public Register Segment;

    public readonly bool HasRex => Family != 0 || Rex != 0 || Rex2;
    public readonly int Mandatory => Family != 0 ? EncodedPrefix : Rep != 0 ? Rep : OperandOverride ? 1 : 0;
}

/// <summary>Reads legacy, REX, REX2, VEX, EVEX, and XOP prefixes and the opcode that follows them.</summary>
internal static class OpcodeReader
{
    internal static int Read(ref InstructionCursor cursor, int bitness, out InstructionPrefix prefix)
    {
        prefix = default;
        int opcode;
        while (true)
        {
            opcode = cursor.Read();
            if (bitness == 64 && opcode is >= 0x40 and <= 0x4F)
                prefix.Rex = opcode;
            else if (TakeLegacyPrefix(opcode, ref prefix))
                prefix.Rex = 0; // A legacy prefix after REX cancels it.
            else
                break;
        }

        if (bitness == 64 && opcode == 0xD5) return ReadRex2(ref cursor, ref prefix);

        prefix.W = (prefix.Rex >> 3) & 1;
        prefix.Reg = (prefix.Rex & 4) << 1;
        prefix.Index = (prefix.Rex & 2) << 2;
        prefix.Rm = (prefix.Rex & 1) << 3;

        int next = cursor.Peek();
        // In legacy modes these bytes can still be LDS, LES, BOUND, or POP.
        if ((opcode is 0xC4 or 0xC5 or 0x62 && (bitness == 64 || next >= 0xC0))
            || (opcode == 0x8F && next >= 0 && (next & 31) >= 8))
            return ReadVector(ref cursor, ref prefix, opcode, bitness);

        if (opcode != 0x0F) return opcode;
        opcode = cursor.Read();
        prefix.Map = opcode switch { 0x38 => 2, 0x3A => 3, _ => 1 };
        return prefix.Map == 1 ? opcode : cursor.Read();
    }

    private static bool TakeLegacyPrefix(int opcode, ref InstructionPrefix prefix)
    {
        switch (opcode)
        {
            case 0x66: prefix.OperandOverride = true; return true;
            case 0x67: prefix.AddressOverride = true; return true;
            case 0xF0: prefix.Lock = true; return true;
            case 0xF2: prefix.Rep = 3; return true;
            case 0xF3: prefix.Rep = 2; return true;
            case 0x26: prefix.Segment = Register.ES; return true;
            case 0x2E: prefix.Segment = Register.CS; return true;
            case 0x36: prefix.Segment = Register.SS; return true;
            case 0x3E: prefix.Segment = Register.DS; return true;
            case 0x64: prefix.Segment = Register.FS; return true;
            case 0x65: prefix.Segment = Register.GS; return true;
            default: return false;
        }
    }

    private static int ReadRex2(ref InstructionCursor cursor, ref InstructionPrefix prefix)
    {
        int payload = cursor.Read();
        prefix.Rex2 = true;
        prefix.Map = payload >> 7;
        prefix.W = (payload >> 3) & 1;
        prefix.Reg = ((payload & 0x40) >> 2) | ((payload & 4) << 1);
        prefix.Index = ((payload & 0x20) >> 1) | ((payload & 2) << 2);
        prefix.Rm = (payload & 0x10) | ((payload & 1) << 3);

        int opcode = cursor.Read();
        int group = opcode & 0xF0;
        if (prefix.Rex != 0 || opcode == 0x0F
            || (prefix.Map == 0 && group is 0x40 or 0x70 or 0xA0 or 0xE0 && opcode != 0xA1)
            || (prefix.Map == 1 && group is 0x30 or 0x80))
            cursor.Failed = true;
        return opcode;
    }

    private static int ReadVector(ref InstructionCursor cursor, ref InstructionPrefix prefix, int lead, int bitness)
    {
        bool vex2 = lead == 0xC5;
        int first = cursor.Read();
        int second = vex2 ? first : cursor.Read();
        prefix.Family = lead switch { 0x62 => 2, 0x8F => 3, _ => 1 };
        prefix.Map = vex2 ? 1 : first & (lead == 0x62 ? 7 : 31);
        prefix.EncodedPrefix = second & 3;
        prefix.W = vex2 ? 0 : second >> 7;
        prefix.V = (~second >> 3) & 15;
        prefix.Reg = (~first >> 4) & 8;
        prefix.Index = vex2 ? 0 : (~first >> 3) & 8;
        prefix.Rm = vex2 ? 0 : (~first >> 2) & 8;
        prefix.VectorLength = (second >> 2) & 1;
        if (lead == 0x62) ReadEvex(ref cursor, ref prefix, first, second, bitness);

        if (prefix.Map is 0 or >= 16 || prefix.Lock || prefix.Rep != 0 || prefix.OperandOverride || prefix.Rex != 0)
            cursor.Failed = true;
        if (bitness != 64) prefix.Reg = prefix.Index = prefix.Rm = 0;
        return cursor.Read();
    }

    private static void ReadEvex(ref InstructionCursor cursor, ref InstructionPrefix prefix,
        int first, int second, int bitness)
    {
        int third = cursor.Read();
        prefix.EvexP2 = third;
        prefix.EvexDefaultFlags = (second >> 3) & 15;
        prefix.Reg |= ~first & 0x10;
        prefix.V |= (~third & 8) << 1;
        prefix.VectorLength = (third >> 5) & 3;
        prefix.Mask = third & 7;
        prefix.BroadcastOrRounding = (third & 16) != 0;
        prefix.Zeroing = (third & 128) != 0;
        if (bitness == 64)
        {
            prefix.Rm |= (first & 8) << 1;
            prefix.Index |= (~second & 4) << 2;
        }
        else if ((second & 4) == 0 || (first & 8) != 0 || (third & 8) == 0 || prefix.Map == 4)
        {
            cursor.Failed = true;
        }
    }
}
