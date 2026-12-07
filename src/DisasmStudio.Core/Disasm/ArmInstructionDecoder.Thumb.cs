using System.Numerics;
using static DisasmStudio.Core.Disasm.ArmOperand;

namespace DisasmStudio.Core.Disasm;

internal static partial class ArmInstructionDecoder
{
    private static readonly string[] ThumbAlu = ["and", "eor", "lsl", "lsr", "asr", "adc", "sbc", "ror", "tst", "rsb", "cmp", "cmn", "orr", "mul", "bic", "mvn"];
    private static readonly string[] ThumbRegTransfers = ["str", "strh", "strb", "ldrsb", "ldr", "ldrh", "ldrb", "ldrsh"];

    private static ArmDecodedInstruction? DecodeThumb16(uint word, ulong address)
    {
        uint d = Field(word, 0, 3), m = Field(word, 3, 3), n = Field(word, 6, 3);
        if ((word & 0xE000) == 0x0000)
        {
            uint op = Field(word, 11, 2);
            if (op == 3)
                return ThumbFlags(Bit(word, 9) ? "sub" : "add", [R(d), R(m), Bit(word, 10) ? Imm(n) : R(n)]);
            uint amount = Field(word, 6, 5);
            if (op == 0 && amount == 0) return ThumbFlags("mov", [R(d), R(m)]);
            return ThumbFlags(op switch { 0 => "lsl", 1 => "lsr", _ => "asr" }, [R(d), R(m), Imm(amount == 0 ? 32 : amount)]);
        }
        if ((word & 0xE000) == 0x2000)
        {
            string op = Field(word, 11, 2) switch { 0 => "mov", 1 => "cmp", 2 => "add", _ => "sub" };
            return ThumbFlags(op, [R(Field(word, 8, 3)), Imm(Field(word, 0, 8))]);
        }
        if ((word & 0xFC00) == 0x4000)
        {
            string op = ThumbAlu[Field(word, 6, 4)];
            return ThumbFlags(op, op == "rsb" ? [R(d), R(m), Imm(0)] : [R(d), R(m)]);
        }
        if ((word & 0xFC00) == 0x4400)
        {
            uint op = Field(word, 8, 2);
            uint dest = d | (Field(word, 7, 1) << 3);
            uint source = Field(word, 3, 4);
            return op switch
            {
                0 => MakeA("add", 2, [R(dest), R(source)], writesPc: true),
                1 => MakeA("cmp", 2, [R(dest), R(source)], flags: true),
                2 => MakeA("mov", 2, [R(dest), R(source)], flow: dest == 15 ? (source == 14 ? FlowKind.Ret : FlowKind.IndirectJump) : FlowKind.Seq),
                _ => null,
            };
        }
        if ((word & 0xF800) == 0x4800)
        {
            var dest = R(Field(word, 8, 3));
            uint displacement = Field(word, 0, 8) << 2;
            return MakeA("ldr", 2, [dest, Imm(unchecked((uint)(((address + 4) & ~3ul) + displacement)))],
                text: $"{dest.Register.Name}, {Mem("pc", displacement).Format()}");
        }
        if ((word & 0xF000) == 0x5000)
            return MakeA(ThumbRegTransfers[Field(word, 9, 3)], 2, [R(d), Mem(R(m).Register.Name, index: R(n).Register.Name)]);
        if ((word & 0xE000) == 0x6000 || (word & 0xF000) == 0x8000)
        {
            bool half = (word & 0xF000) == 0x8000;
            bool bytes = !half && Bit(word, 12);
            string operation = (Bit(word, 11) ? "ldr" : "str") + (half ? "h" : bytes ? "b" : "");
            return MakeA(operation, 2, [R(d), Mem(R(m).Register.Name, Field(word, 6, 5) << (half ? 1 : bytes ? 0 : 2))]);
        }
        if ((word & 0xF000) == 0x9000)
            return MakeA(Bit(word, 11) ? "ldr" : "str", 2, [R(Field(word, 8, 3)), Mem("sp", Field(word, 0, 8) << 2)]);
        if ((word & 0xF000) == 0xA000)
        {
            var rd = R(Field(word, 8, 3));
            uint immediate = Field(word, 0, 8) << 2;
            return Bit(word, 11) ? MakeA("add", 2, [rd, Reg("sp"), Imm(immediate)])
                : MakeA("adr", 2, [rd, Imm(unchecked((uint)(((address + 4) & ~3ul) + immediate)))]);
        }
        if ((word & 0xFF00) == 0xB000)
            return MakeA(Bit(word, 7) ? "sub" : "add", 2, [Reg("sp"), Imm(Field(word, 0, 7) << 2)]);
        if ((word & 0xFF00) == 0xB200)
            return MakeA(Field(word, 6, 2) switch { 0 => "sxth", 1 => "sxtb", 2 => "uxth", _ => "uxtb" }, 2, [R(d), R(m)]);
        if ((word & 0xF600) == 0xB400)
        {
            bool load = Bit(word, 11);
            uint registers = Field(word, 0, 8) | (Bit(word, 8) ? 1u << (load ? 15 : 14) : 0);
            return registers == 0 ? null : ThumbStack(load, 2, registers);
        }
        if ((word & 0xFF00) == 0xBA00)
        {
            string? rev = Field(word, 6, 2) switch { 0 => "rev", 1 => "rev16", 3 => "revsh", _ => null };
            return rev is null ? null : MakeA(rev, 2, [R(d), R(m)]);
        }
        if ((word & 0xFF00) == 0xBE00) return MakeA("bkpt", 2, [Imm(Field(word, 0, 8))], flow: FlowKind.Interrupt);
        if ((word & 0xFF00) == 0xBF00) return ThumbHintOrIt(word);
        if ((word & 0xF000) == 0xC000)
        {
            uint basis = Field(word, 8, 3), registers = Field(word, 0, 8);
            if (registers == 0) return null;
            bool load = Bit(word, 11);
            bool post = !load || !Bit(registers, (int)basis);
            return MakeA(load ? "ldm" : "stm", 2, [R(basis), .. Registers(registers)], writeBack: post,
                text: $"{R(basis).Register.Name}{(post ? "!" : "")}, {RegisterList(registers)}");
        }
        if ((word & 0xFF00) == 0xDE00) return MakeA("udf", 2, [Imm(Field(word, 0, 8))], flow: FlowKind.Interrupt);
        if ((word & 0xFF00) == 0xDF00) return MakeA("svc", 2, [Imm(Field(word, 0, 8))], flow: FlowKind.Interrupt);
        return null;
    }

    private static ArmDecodedInstruction? ThumbHintOrIt(uint word)
    {
        uint condition = Field(word, 4, 4), mask = Field(word, 0, 4);
        if (mask == 0)
        {
            string? hint = condition switch { 0 => "nop", 1 => "yield", 2 => "wfe", 3 => "wfi", 4 => "sev", 5 => "sevl", _ => null };
            return hint is null ? MakeA("hint", 2, [Imm(condition)]) : MakeA(hint, 2, []);
        }
        if (condition >= 14) return null;
        byte state = (byte)word;
        string mnemonic = "it";
        for (byte next = AdvanceIt(state); next != 0; next = AdvanceIt(next)) mnemonic += (next >> 4) == condition ? "t" : "e";
        return Make("it", 2, [], mnemonic: mnemonic, text: ConditionName(condition)) with { ItState = state };
    }

    internal static byte AdvanceIt(byte state) => (state & 7) == 0 ? (byte)0 : (byte)((state & 0xE0) | ((state << 1) & 0x1F));

    private static ArmDecodedInstruction ThumbFlags(string operation, ArmOperand[] operands) => MakeA(operation, 2, operands, flags: true)
        with { SuppressFlagsInIt = operation is not ("cmp" or "cmn" or "tst" or "teq") };

    private static ArmDecodedInstruction ThumbStack(bool load, int length, uint registers) => MakeA(load ? "pop" : "push", length, Registers(registers),
        flow: load && Bit(registers, 15) ? FlowKind.Ret : FlowKind.Seq, text: RegisterList(registers), width: length == 4 ? ".w" : "");

    private static ArmDecodedInstruction? DecodeThumb32(uint high, uint low, ulong address)
    {
        uint word = (high << 16) | low;
        uint n = high & 15, d = Field(low, 8, 4), m = Field(low, 0, 4);
        if (high is 0xE92D or 0xE8BD && low != 0) return ThumbStack(high == 0xE8BD, 4, low);
        if ((word & 0xFFFF_FFF0) == 0xF3AF_8000)
        {
            string? hint = (word & 15) switch { 0 => "nop", 1 => "yield", 2 => "wfe", 3 => "wfi", 4 => "sev", _ => null };
            if (hint is not null) return MakeA(hint, 4, [], width: ".w");
        }
        if ((word & 0xFFF0_FFE0) == 0xE8D0_F000)
        {
            bool halfword = Bit(low, 4);
            var offset = Mem(R(n).Register.Name, index: R(m).Register.Name) with { Shift = halfword ? ArmShift.Lsl : ArmShift.None, ShiftValue = halfword ? 1 : 0 };
            return MakeA(halfword ? "tbh" : "tbb", 4, [offset], flow: FlowKind.IndirectJump);
        }
        if ((word & 0xFFD0_FFFF) is 0xE810_C000 or 0xE990_C000)
            return ExceptionFrame(true, Bit(high, 8) ? "ia" : "db", n, Bit(high, 5), 0);
        if ((word & 0xFFDF_FFE0) is 0xE80D_C000 or 0xE98D_C000)
            return ExceptionFrame(false, Bit(high, 8) ? "ia" : "db", n, Bit(high, 5), low & 31);
        if ((high & 0xFFC0) is 0xE880 or 0xE900)
        {
            bool load = Bit(high, 4), decrement = Bit(high, 8), writeBack = Bit(high, 5);
            if (low == 0 || n == 15) return null;
            string op = (load ? "ldm" : "stm") + (decrement ? "db" : "");
            return MakeA(op, 4, [R(n), .. Registers(low)], writeBack: writeBack,
                flow: load && Bit(low, 15) ? FlowKind.IndirectJump : FlowKind.Seq,
                text: $"{R(n).Register.Name}{(writeBack ? "!" : "")}, {RegisterList(low)}", width: ".w");
        }
        if ((word & 0xFE40_0000) == 0xE840_0000 && (Bit(high, 8) || Bit(high, 5)))
        {
            bool load = Bit(high, 4), pre = Bit(high, 8), writeBack = Bit(high, 5);
            long displacement = (long)Field(low, 0, 8) << 2;
            if (!Bit(high, 7)) displacement = -displacement;
            var first = R(Field(low, 12, 4));
            var second = R(d);
            string op = load ? "ldrd" : "strd";
            return pre ? MakeA(op, 4, [first, second, Mem(R(n).Register.Name, displacement)], writeBack: writeBack)
                : MakeA(op, 4, [first, second, Mem(R(n).Register.Name), Imm(displacement)], writeBack: true);
        }
        uint imm12 = Field(high, 10, 1) << 11 | Field(low, 12, 3) << 8 | Field(low, 0, 8);
        if ((word & 0xFBF0_8000) is 0xF240_0000 or 0xF2C0_0000)
            return MakeA(Bit(high, 7) ? "movt" : "movw", 4, [R(d), Imm((n << 12) | imm12)]);
        if ((word & 0xFBF0_8000) is 0xF200_0000 or 0xF2A0_0000)
        {
            bool subtract = Bit(high, 7);
            long difference = subtract ? -(long)imm12 : imm12;
            return n == 15 ? MakeA("adr", 4, [R(d), Imm(unchecked((uint)(((address + 4) & ~3ul) + (ulong)difference)))], width: ".w")
                : Make(subtract ? "sub" : "add", 4, [R(d), R(n), Imm(imm12)], mnemonic: subtract ? "subw" : "addw");
        }
        if ((word & 0xFA00_8000) == 0xF000_0000 && ThumbExpandImmediate(imm12, out uint expanded))
            return ThumbData(high, d, n, Imm(expanded));
        if ((word & 0xFE00_8000) == 0xEA00_0000)
        {
            uint kind = Field(low, 4, 2), amount = (Field(low, 12, 3) << 2) | Field(low, 6, 2);
            var shifted = R(m) with { Shift = ImmediateShift(kind, amount), ShiftValue = (int)(amount == 0 && kind is 1 or 2 ? 32 : amount) };
            return ThumbData(high, d, n, shifted);
        }
        if ((word & 0xFF80_F0F0) == 0xFA00_F000)
            return MakeA(Field(high, 5, 2) switch { 0 => "lsl", 1 => "lsr", 2 => "asr", _ => "ror" }, 4, [R(d), R(n), R(m)], flags: Bit(high, 4), width: ".w");
        if ((word & 0xFFF0_00E0) == 0xFB00_0000)
        {
            uint a = Field(low, 12, 4);
            bool subtract = Bit(low, 4);
            if (a == 15 && subtract) return null;
            return a == 15 ? MakeA("mul", 4, [R(d), R(n), R(m)]) : MakeA(subtract ? "mls" : "mla", 4, [R(d), R(n), R(m), R(a)]);
        }
        if ((word & 0xFFD0_F0F0) == 0xFB90_F0F0)
            return MakeA(Bit(high, 5) ? "udiv" : "sdiv", 4, [R(d), R(n), R(m)]);
        if ((high & 0xFE00) == 0xF800) return ThumbSingleTransfer(high, low, address);
        return null;
    }

    private static ArmDecodedInstruction? ThumbData(uint high, uint d, uint n, ArmOperand right)
    {
        uint code = Field(high, 5, 4);
        bool flags = Bit(high, 4);
        if (d == 15 && flags)
        {
            string? test = code switch { 0 => "tst", 4 => "teq", 8 => "cmn", 13 => "cmp", _ => null };
            return test is null ? null : MakeA(test, 4, [R(n), right], flags: true, width: ".w");
        }
        if (n == 15 && code is 2 or 3) return MakeA(code == 2 ? "mov" : "mvn", 4, [R(d), right], flags: flags, width: ".w");
        string? op = code switch
        {
            0 => "and", 1 => "bic", 2 => "orr", 3 => "orn", 4 => "eor", 8 => "add", 10 => "adc", 11 => "sbc", 13 => "sub", 14 => "rsb", _ => null,
        };
        return op is null ? null : MakeA(op, 4, [R(d), R(n), right], flags: flags, writesPc: true, width: ".w");
    }

    private static bool ThumbExpandImmediate(uint value, out uint expanded)
    {
        uint bits = value & 0xFF;
        if (value >= 0x400)
        {
            expanded = BitOperations.RotateRight(0x80 | (value & 0x7F), (int)(value >> 7));
            return true;
        }
        uint mode = value >> 8;
        expanded = mode switch { 0 => bits, 1 => bits | (bits << 16), 2 => (bits << 8) | (bits << 24), _ => bits * 0x0101_0101u };
        return bits != 0 || mode == 0;
    }

    private static ArmDecodedInstruction? ThumbSingleTransfer(uint high, uint low, ulong address)
    {
        uint t = Field(low, 12, 4), n = high & 15, size = Field(high, 5, 2);
        bool signed = Bit(high, 8), load = Bit(high, 4), positiveOffset = Bit(high, 7);
        if (size == 3 || (signed && (!load || size >= 2)) || (t == 15 && size != 2)) return null;
        string op = (load ? "ldr" : "str") + (size switch { 0 => signed ? "sb" : "b", 1 => signed ? "sh" : "h", _ => "" });
        if (load && n == 15)
        {
            long displacement = positiveOffset ? (low & 0xFFF) : -(long)(low & 0xFFF);
            ulong pc = (address + 4) & ~3ul;
            return MakeA(op, 4, [R(t), Imm(unchecked((uint)(pc + (ulong)displacement)))], writesPc: true,
                text: $"{R(t).Register.Name}, {Mem("pc", displacement).Format()}", width: ".w");
        }
        if (n == 15) return null;
        string basis = R(n).Register.Name;
        if (positiveOffset) return MakeA(op, 4, [R(t), Mem(basis, low & 0xFFF)], writesPc: load, width: ".w");
        if ((low & 0x0FC0) == 0)
        {
            int shift = (int)Field(low, 4, 2);
            var mem = Mem(basis, index: R(low & 15).Register.Name) with { Shift = shift != 0 ? ArmShift.Lsl : ArmShift.None, ShiftValue = shift };
            return MakeA(op, 4, [R(t), mem], writesPc: load, width: ".w");
        }
        if (!Bit(low, 11)) return null;
        bool pre = Bit(low, 10), add = Bit(low, 9), writeBack = Bit(low, 8);
        if (!pre && !writeBack) return null;
        long offset = add ? low & 0xFF : -(long)(low & 0xFF);
        if (pre && add && !writeBack) op += "t";
        return pre ? MakeA(op, 4, [R(t), Mem(basis, offset)], writeBack: writeBack, writesPc: load)
            : MakeA(op, 4, [R(t), Mem(basis), Imm(offset)], writeBack: true, writesPc: load);
    }
}
