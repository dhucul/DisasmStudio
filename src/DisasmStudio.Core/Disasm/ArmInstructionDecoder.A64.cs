using System.Numerics;
using static DisasmStudio.Core.Disasm.ArmOperand;

namespace DisasmStudio.Core.Disasm;

internal static partial class ArmInstructionDecoder
{
    private static ArmDecodedInstruction? DecodeA64(uint word, ulong address)
    {
        bool wide = Bit(word, 31);
        uint d = Field(word, 0, 5), n = Field(word, 5, 5), m = Field(word, 16, 5);
        var rd = X(d, wide);
        var rn = X(n, wide);
        var rm = X(m, wide);
        int size = wide ? 64 : 32;

        if ((word & 0xFFFF_F01F) == 0xD503_201F)
        {
            uint hint = Field(word, 5, 7);
            string? name = hint switch
            {
                0 => "nop", 1 => "yield", 2 => "wfe", 3 => "wfi", 4 => "sev", 5 => "sevl", 6 => "dgh", 7 => "xpaclri",
                25 => "paciasp", 27 => "pacibsp", 29 => "autiasp", 31 => "autibsp", _ => null,
            };
            return name is null ? Make("hint", 4, [Imm(hint)]) : Make(name, 4, []);
        }
        if ((word & 0xFF00_0000) == 0xD400_0000)
        {
            string? name = (word & 0xFFE0_001F) switch
            {
                0xD400_0001 => "svc", 0xD400_0002 => "hvc", 0xD400_0003 => "smc", 0xD420_0000 => "brk", 0xD440_0000 => "hlt", _ => null,
            };
            if (name is not null) return Make(name, 4, [Imm(Field(word, 5, 16))], flow: FlowKind.Interrupt);
        }
        if ((word & 0x1F00_0000) == 0x1000_0000)
        {
            long displacement = Sx((Field(word, 5, 19) << 2) | Field(word, 29, 2), 21);
            bool page = Bit(word, 31);
            long target = unchecked((long)(page ? address & ~0xFFFul : address) + (page ? displacement << 12 : displacement));
            return Make(page ? "adrp" : "adr", 4, [X(d), Imm(target)]);
        }
        if ((word & 0x1F80_0000) == 0x1280_0000)
        {
            uint operation = Field(word, 29, 2);
            int shift = 16 * (int)Field(word, 21, 2);
            if (operation == 1 || shift >= size) return null;
            var value = Imm(Field(word, 5, 16)) with { Shift = shift == 0 ? ArmShift.None : ArmShift.Lsl, ShiftValue = shift };
            return Make(operation switch { 0 => "movn", 2 => "movz", _ => "movk" }, 4, [rd, value]);
        }

        if ((word & 0x1F80_0000) == 0x1100_0000)
        {
            bool flags = Bit(word, 29);
            uint immediate = Field(word, 10, 12);
            int shift = Bit(word, 22) ? 12 : 0;
            rn = X(n, wide, sp: true);
            rd = X(d, wide, sp: !flags);
            if (immediate == 0 && shift == 0 && !flags && !Bit(word, 30) && (d == 31 || n == 31)) return Make("mov", 4, [rd, rn]);
            return A64AddSub(word, rd, rn, Imm(immediate) with { Shift = shift == 0 ? ArmShift.None : ArmShift.Lsl, ShiftValue = shift });
        }
        if ((word & 0x1F00_0000) == 0x0B00_0000)
        {
            if (Bit(word, 21))
            {
                if (Field(word, 22, 2) != 0 || Field(word, 10, 3) > 4) return null;
                uint extend = Field(word, 13, 3);
                rd = X(d, wide, sp: !Bit(word, 29));
                rn = X(n, wide, sp: true);
                rm = X(m, wide && (extend & 3) == 3) with { Extend = (ArmExtend)(extend + 1), ShiftValue = (int)Field(word, 10, 3) };
                return A64AddSub(word, rd, rn, rm);
            }
            uint shift = Field(word, 22, 2), amount = Field(word, 10, 6);
            if (shift == 3 || amount >= size) return null;
            rm = ShiftA64(rm, shift, amount);
            if (Bit(word, 30) && n == 31 && (!Bit(word, 29) || d != 31))
                return Make(Bit(word, 29) ? "negs" : "neg", 4, [rd, rm], flags: Bit(word, 29));
            return A64AddSub(word, rd, rn, rm);
        }
        if ((word & 0x1F00_0000) == 0x0A00_0000)
        {
            uint shift = Field(word, 22, 2), amount = Field(word, 10, 6);
            if (amount >= size) return null;
            rm = ShiftA64(rm, shift, amount);
            return A64Logical(word, rd, rn, rm, Bit(word, 21));
        }
        if ((word & 0x1F80_0000) == 0x1200_0000)
        {
            if (!TryA64Bitmask(word, size, out long immediate)) return null;
            return A64Logical(word, X(d, wide, sp: Field(word, 29, 2) != 3), rn, Imm(immediate), invert: false);
        }
        if ((word & 0x1F80_0000) == 0x1300_0000)
        {
            uint r = Field(word, 16, 6), s = Field(word, 10, 6);
            uint code = Field(word, 29, 2);
            if (r >= size || s >= size || Bit(word, 22) != wide || code == 3) return null;
            if (code == 0 && s == size - 1) return Make("asr", 4, [rd, rn, Imm(r)]);
            if (code == 2 && s == size - 1) return Make("lsr", 4, [rd, rn, Imm(r)]);
            if (code == 2 && s + 1 == r) return Make("lsl", 4, [rd, rn, Imm(size - r)]);
            if (r == 0 && s is 7 or 15 or 31 && code is 0 or 2)
            {
                if ((s == 31 && !wide) || (code == 2 && wide)) return Make(code == 2 ? "ubfm" : "sbfm", 4, [rd, rn, Imm(r), Imm(s)]);
                string alias = (code == 0 ? "sxt" : "uxt") + (s switch { 7 => "b", 15 => "h", _ => "w" });
                return Make(alias, 4, [rd, X(n, false)]);
            }
            return Make(code switch { 0 => "sbfm", 1 => "bfm", _ => "ubfm" }, 4, [rd, rn, Imm(r), Imm(s)]);
        }
        if ((word & 0x3FE0_0800) == 0x1A80_0000)
        {
            uint condition = Field(word, 12, 4);
            uint operation = (Bit(word, 30) ? 2u : 0u) | Field(word, 10, 1);
            if (n == 31 && m == 31 && operation is 1 or 2 && condition < 14)
            {
                condition ^= 1;
                string mnemonic = operation == 1 ? "cset" : "csetm";
                return Make(mnemonic, 4, [rd], condition: (ArmCondition)condition, text: $"{rd.Register.Name}, {ConditionName(condition)}");
            }
            return Make(operation switch { 0 => "csel", 1 => "csinc", 2 => "csinv", _ => "csneg" }, 4, [rd, rn, rm],
                condition: (ArmCondition)condition, text: $"{rd.Register.Name}, {rn.Register.Name}, {rm.Register.Name}, {ConditionName(condition)}");
        }
        string? binary = (word & 0x7FE0_FC00) switch
        {
            0x1AC0_0800 => "udiv", 0x1AC0_0C00 => "sdiv", 0x1AC0_2000 => "lsl", 0x1AC0_2400 => "lsr",
            0x1AC0_2800 => "asr", 0x1AC0_2C00 => "ror", _ => null,
        };
        if (binary is not null) return Make(binary, 4, [rd, rn, rm]);
        if ((word & 0x7FE0_0000) == 0x1B00_0000)
        {
            uint a = Field(word, 10, 5);
            bool subtract = Bit(word, 15);
            return a == 31 ? Make(subtract ? "mneg" : "mul", 4, [rd, rn, rm])
                : Make(subtract ? "msub" : "madd", 4, [rd, rn, rm, X(a, wide)]);
        }
        return A64LoadStore(word, address);
    }

    private static string ConditionName(uint condition) => ((ArmCondition)condition).ToString().ToLowerInvariant();

    private static ArmOperand ShiftA64(ArmOperand operand, uint type, uint amount) => amount == 0
        ? operand : operand with { Shift = (ArmShift)(type + 1), ShiftValue = (int)amount };

    private static ArmDecodedInstruction A64AddSub(uint word, ArmOperand destination, ArmOperand left, ArmOperand right)
    {
        bool flags = Bit(word, 29), subtract = Bit(word, 30);
        if (flags && Field(word, 0, 5) == 31) return Make(subtract ? "cmp" : "cmn", 4, [left, right], flags: true);
        string operation = subtract ? (flags ? "subs" : "sub") : (flags ? "adds" : "add");
        return Make(operation, 4, [destination, left, right], flags: flags);
    }

    private static ArmDecodedInstruction A64Logical(uint word, ArmOperand destination, ArmOperand left, ArmOperand right, bool invert)
    {
        uint code = Field(word, 29, 2);
        if (code == 1 && Field(word, 5, 5) == 31 && right.Type == ArmOperandKind.Register && right.Shift == ArmShift.None)
            return Make(invert ? "mvn" : "mov", 4, [destination, right]);
        if (code == 3 && Field(word, 0, 5) == 31 && !invert) return Make("tst", 4, [left, right], flags: true);
        string operation = code switch { 0 => invert ? "bic" : "and", 1 => invert ? "orn" : "orr", 2 => invert ? "eon" : "eor", _ => invert ? "bics" : "ands" };
        return Make(operation, 4, [destination, left, right], flags: code == 3);
    }

    private static bool TryA64Bitmask(uint word, int size, out long result)
    {
        result = 0;
        uint n = Field(word, 22, 1), imms = Field(word, 10, 6), immr = Field(word, 16, 6);
        if (n != 0 && size == 32) return false;
        int log = BitOperations.Log2((n << 6) | (~imms & 63));
        if (log < 1) return false;
        int width = 1 << log;
        uint levels = (uint)width - 1;
        uint s = imms & levels, r = immr & levels;
        if (s == levels) return false;
        ulong pattern = (1ul << ((int)s + 1)) - 1;
        ulong mask = width == 64 ? ulong.MaxValue : (1ul << width) - 1;
        if (r != 0) pattern = ((pattern >> (int)r) | (pattern << (width - (int)r))) & mask;
        ulong replicated = 0;
        for (int i = 0; i < size; i += width) replicated |= pattern << i;
        result = unchecked((long)replicated);
        return true;
    }

    private static ArmDecodedInstruction? A64LoadStore(uint word, ulong address)
    {
        uint kind = word & 0x3B00_0000, size = Field(word, 30, 2), opc = Field(word, 22, 2);
        uint t = Field(word, 0, 5), n = Field(word, 5, 5);
        bool vector = Bit(word, 26);
        string basis = ArmBranchDecoder.A64Register(n, true, stackPointer: true);
        if (kind == 0x1800_0000)
        {
            if (size == 3) return null;
            ulong label = unchecked(address + (ulong)(Sx(Field(word, 5, 19), 19) * 4L));
            var rt = vector ? V(t, (int)size + 2) : X(t, size != 0);
            return Make(!vector && size == 2 ? "ldrsw" : "ldr", 4, [rt, Imm(unchecked((long)label))]);
        }
        if ((word & 0x3A00_0000) == 0x2800_0000)
        {
            uint mode = Field(word, 23, 2);
            bool load = Bit(word, 22);
            if (size == 3 || (!vector && size == 1 && !load)) return null;
            int scale = vector ? (int)size + 2 : size == 2 ? 3 : 2;
            long displacement = (long)Sx(Field(word, 15, 7), 7) << scale;
            uint t2 = Field(word, 10, 5);
            var rt = vector ? V(t, scale) : X(t, size != 0);
            var rt2 = vector ? V(t2, scale) : X(t2, size != 0);
            string mnemonic = !vector && size == 1 ? "ldpsw" : mode == 0 ? (load ? "ldnp" : "stnp") : (load ? "ldp" : "stp");
            return mode == 1 ? Make(mnemonic, 4, [rt, rt2, Mem(basis), Imm(displacement)], writeBack: true)
                : Make(mnemonic, 4, [rt, rt2, Mem(basis, displacement)], writeBack: mode == 3);
        }
        if ((word & 0x3F00_0000) == 0x0800_0000 && !vector)
        {
            uint fixedBits = word & 0x3FE0_FC00;
            string? name = fixedBits switch
            {
                0x0840_7C00 => "ldxr", 0x0840_FC00 => "ldaxr", 0x0800_7C00 => "stxr", 0x0800_FC00 => "stlxr",
                0x08C0_FC00 => "ldar", 0x0880_FC00 => "stlr", _ => null,
            };
            if (name is null) return null;
            uint status = Field(word, 16, 5);
            bool exclusiveStore = name is "stxr" or "stlxr";
            if (!exclusiveStore && status != 31) return null;
            name += size switch { 0 => "b", 1 => "h", _ => "" };
            var rt = X(t, size == 3);
            return exclusiveStore ? Make(name, 4, [X(status, false), rt, Mem(basis)]) : Make(name, 4, [rt, Mem(basis)]);
        }
        if (kind is not (0x3800_0000 or 0x3900_0000)) return null;
        bool loadSingle = vector ? (opc & 1) != 0 : opc != 0;
        bool signed = !vector && opc >= 2;
        if ((signed && (size == 3 || (size == 2 && opc == 3))) || (vector && opc >= 2 && size != 0)) return null;
        int logWidth = vector && opc >= 2 ? 4 : (int)size;
        var reg = vector ? V(t, logWidth) : X(t, size == 3 || (signed && opc == 2));
        string suffix = vector ? "" : size switch { 0 => signed ? "sb" : "b", 1 => signed ? "sh" : "h", 2 when signed => "sw", _ => "" };
        string op = (loadSingle ? "ldr" : "str") + suffix;
        if (kind == 0x3900_0000) return Make(op, 4, [reg, Mem(basis, (long)Field(word, 10, 12) << logWidth)]);
        uint modeSingle = Field(word, 10, 2);
        if (Bit(word, 21))
        {
            uint option = Field(word, 13, 3);
            if (modeSingle != 2 || (option & 2) == 0) return null;
            var index = ArmBranchDecoder.A64Register(Field(word, 16, 5), (option & 1) != 0);
            int amount = Bit(word, 12) ? logWidth : 0;
            var memory = Mem(basis, index: index) with
            {
                ShiftValue = amount, Extend = option == 3 ? ArmExtend.None : (ArmExtend)(option + 1),
                Shift = option == 3 && amount > 0 ? ArmShift.Lsl : ArmShift.None,
            };
            return Make(op, 4, [reg, memory]);
        }
        int displacementSingle = Sx(Field(word, 12, 9), 9);
        return modeSingle switch
        {
            0 => Make((loadSingle ? "ldur" : "stur") + suffix, 4, [reg, Mem(basis, displacementSingle)]),
            1 => Make(op, 4, [reg, Mem(basis), Imm(displacementSingle)], writeBack: true),
            2 when !vector => Make((loadSingle ? "ldtr" : "sttr") + suffix, 4, [reg, Mem(basis, displacementSingle)]),
            3 => Make(op, 4, [reg, Mem(basis, displacementSingle)], writeBack: true),
            _ => null,
        };
    }

    private static ArmOperand V(uint register, int scale) => Reg("bhsdq"[scale] + register.ToString(System.Globalization.CultureInfo.InvariantCulture));
}
