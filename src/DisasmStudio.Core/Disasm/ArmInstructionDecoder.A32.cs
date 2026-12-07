using System.Numerics;
using static DisasmStudio.Core.Disasm.ArmOperand;

namespace DisasmStudio.Core.Disasm;

internal static partial class ArmInstructionDecoder
{
    private static readonly string[] DataOperations = ["and", "eor", "sub", "rsb", "add", "adc", "sbc", "rsc", "tst", "teq", "cmp", "cmn", "orr", "mov", "bic", "mvn"];

    private static ArmDecodedInstruction? DecodeA32(uint word, ulong address)
    {
        uint condition = word >> 28;
        if (condition == 15)
        {
            bool rfe = (word & 0xFE50_FFFF) == 0xF810_0A00;
            bool srs = (word & 0xFE5F_FFE0) == 0xF84D_0500;
            if (!rfe && !srs) return null;
            bool before = Bit(word, 24), increment = Bit(word, 23);
            string mode = increment ? (before ? "ib" : "ia") : (before ? "db" : "da");
            return ExceptionFrame(rfe, mode, Field(word, 16, 4), Bit(word, 21), word & 31);
        }
        var cc = (ArmCondition)condition;

        if ((word & 0x0FFF_FFF0) == 0x0320_F000)
        {
            string? hint = (word & 15) switch { 0 => "nop", 1 => "yield", 2 => "wfe", 3 => "wfi", 4 => "sev", _ => null };
            if (hint is not null) return MakeA(hint, 4, [], cc);
        }
        if ((word & 0x0FF0_00F0) == 0x0120_0070)
        {
            uint immediate = Field(word, 8, 12) << 4 | Field(word, 0, 4);
            return MakeA("bkpt", 4, [Imm(immediate)], cc, flow: FlowKind.Interrupt);
        }
        if ((word & 0x0F00_0000) == 0x0F00_0000) return MakeA("svc", 4, [Imm(Field(word, 0, 24))], cc, flow: FlowKind.Interrupt);

        if ((word & 0x0FB0_0000) == 0x0300_0000)
        {
            uint immediate = Field(word, 16, 4) << 12 | Field(word, 0, 12);
            return MakeA(Bit(word, 22) ? "movt" : "movw", 4, [R(Field(word, 12, 4)), Imm(immediate)], cc, writesPc: true);
        }
        if ((word & 0x0FC0_00F0) == 0x0000_0090)
        {
            bool accumulate = Bit(word, 21);
            var dest = R(Field(word, 16, 4));
            var left = R(Field(word, 0, 4));
            var right = R(Field(word, 8, 4));
            if (accumulate) return MakeA("mla", 4, [dest, left, right, R(Field(word, 12, 4))], cc, flags: Bit(word, 20));
            return MakeA("mul", 4, [dest, left, right], cc, flags: Bit(word, 20));
        }
        if ((word & 0x0FD0_F0F0) == 0x0710_F010)
            return MakeA(Bit(word, 21) ? "udiv" : "sdiv", 4, [R(Field(word, 16, 4)), R(Field(word, 0, 4)), R(Field(word, 8, 4))], cc);
        if ((word & 0x0E00_0000) == 0x0800_0000) return A32Multiple(word, cc);
        if ((word & 0x0C00_0000) == 0x0400_0000) return A32Transfer(word, cc, halfword: false);
        if ((word & 0x0E00_0090) == 0x0000_0090 && Field(word, 5, 2) != 0) return A32Transfer(word, cc, halfword: true);
        if ((word & 0x0C00_0000) != 0) return null;

        bool immediateForm = Bit(word, 25), setFlags = Bit(word, 20);
        uint code = Field(word, 21, 4);
        uint rd = Field(word, 12, 4), rn = Field(word, 16, 4);
        if (!immediateForm && Bit(word, 4) && Bit(word, 7)) return null;
        if (code is >= 8 and <= 11 && (!setFlags || rd != 0)) return null;
        if (code is 13 or 15 && rn != 0) return null;
        var operand = immediateForm ? Imm(BitOperations.RotateRight(Field(word, 0, 8), 2 * (int)Field(word, 8, 4))) : A32Shift(word);
        bool compares = code is >= 8 and <= 11;
        if (immediateForm && rn == 15 && !setFlags && code is 2 or 4)
        {
            long displacement = code == 2 ? -operand.Immediate : operand.Immediate;
            return MakeA("adr", 4, [R(rd), Imm(unchecked((uint)(address + 8 + (ulong)displacement)))], cc, writesPc: true);
        }
        var operands = compares ? [R(rn), operand] : code is 13 or 15 ? [R(rd), operand] : new[] { R(rd), R(rn), operand };
        return MakeA(DataOperations[code], 4, operands, cc, flags: setFlags, writesPc: !compares);
    }

    private static ArmOperand A32Shift(uint word)
    {
        var register = R(Field(word, 0, 4));
        uint kind = Field(word, 5, 2), amount = Field(word, 7, 5);
        if (Bit(word, 4))
            return register with { Shift = (ArmShift)(kind + 1), ShiftRegister = R(Field(word, 8, 4)).Register };
        return register with { Shift = ImmediateShift(kind, amount), ShiftValue = (int)(amount == 0 && kind is 1 or 2 ? 32 : amount) };
    }

    private static ArmDecodedInstruction? A32Multiple(uint word, ArmCondition cc)
    {
        uint registers = Field(word, 0, 16), n = Field(word, 16, 4);
        if (registers == 0 || n == 15) return null;
        bool load = Bit(word, 20), pre = Bit(word, 24), add = Bit(word, 23), writeBack = Bit(word, 21), user = Bit(word, 22);
        if (n == 13 && writeBack && !user && ((!load && pre && !add) || (load && !pre && add)))
            return MakeA(load ? "pop" : "push", 4, Registers(registers), cc, flow: load && Bit(registers, 15) ? FlowKind.Ret : FlowKind.Seq,
                text: RegisterList(registers));
        string mnemonic = (load ? "ldm" : "stm") + (add ? (pre ? "ib" : "") : (pre ? "db" : "da"));
        string rendered = R(n).Register.Name + (writeBack ? "!" : "") + ", " + RegisterList(registers) + (user ? "^" : "");
        return MakeA(mnemonic, 4, [R(n), .. Registers(registers)], cc, writeBack: writeBack,
            flow: load && Bit(registers, 15) ? FlowKind.IndirectJump : FlowKind.Seq, text: rendered);
    }

    private static ArmDecodedInstruction? A32Transfer(uint word, ArmCondition cc, bool halfword)
    {
        bool load = Bit(word, 20), pre = Bit(word, 24), add = Bit(word, 23), writeBack = Bit(word, 21);
        bool registerOffset;
        string suffix;
        uint immediate;
        if (halfword)
        {
            uint kind = Field(word, 5, 2);
            if (kind != 1 && !load) return null;
            suffix = kind switch { 1 => "h", 2 => "sb", _ => "sh" };
            registerOffset = !Bit(word, 22);
            immediate = Field(word, 8, 4) << 4 | Field(word, 0, 4);
            if (registerOffset && Field(word, 8, 4) != 0) return null;
        }
        else
        {
            suffix = Bit(word, 22) ? "b" : "";
            registerOffset = Bit(word, 25);
            immediate = Field(word, 0, 12);
            if (registerOffset && Bit(word, 4)) return null;
        }

        uint t = Field(word, 12, 4), n = Field(word, 16, 4);
        string operation = (load ? "ldr" : "str") + suffix;
        if (!pre && writeBack) operation += "t";
        var offset = registerOffset ? (halfword ? R(Field(word, 0, 4)) : A32Shift(word)) : Imm(add ? immediate : -(long)immediate);
        if (registerOffset && !add) offset = offset with { SubtractIndex = true };
        var memory = pre && registerOffset ? Mem(R(n).Register.Name, index: offset.Register.Name) with
        {
            Shift = offset.Shift, ShiftValue = offset.ShiftValue, SubtractIndex = !add,
        } : Mem(R(n).Register.Name, pre ? offset.Immediate : 0);
        string? text = !pre && registerOffset && !add ? $"{R(t).Register.Name}, {memory.Format()}, -{offset.Format()}" : null;
        return MakeA(operation, 4, pre ? [R(t), memory] : [R(t), memory, offset], cc, writeBack: !pre || writeBack,
            writesPc: load, text: text);
    }

    private static ArmDecodedInstruction? ExceptionFrame(bool load, string mode, uint basis, bool writeBack, uint processorMode)
    {
        if (load && basis == 15) return null;
        var register = R(basis);
        string text = register.Format() + (writeBack ? "!" : "");
        return load
            ? Make("rfe" + mode, 4, [register], writeBack: writeBack, flow: FlowKind.Ret, text: text)
            : Make("srs" + mode, 4, [register, Imm(processorMode)], writeBack: writeBack,
                text: text + ", " + ArmOperand.Number(processorMode));
    }

    private static ArmOperand[] Registers(uint bits) => Enumerable.Range(0, 16).Where(i => Bit(bits, i)).Select(i => R((uint)i)).ToArray();
    private static string RegisterList(uint bits) => "{" + string.Join(", ", Registers(bits).Select(op => op.Register.Name)) + "}";

    private static ArmDecodedInstruction MakeA(string operation, int length, ArmOperand[] operands,
        ArmCondition cc = ArmCondition.Al, bool flags = false, bool writeBack = false, FlowKind flow = FlowKind.Seq,
        bool writesPc = false, string? text = null, string width = "")
    {
        if (writesPc && operands.Length != 0 && operands[0].Register.Name == "pc") flow = FlowKind.IndirectJump;
        if (cc != ArmCondition.Al && flow is FlowKind.IndirectJump or FlowKind.Ret or FlowKind.Interrupt)
            flow = FlowKind.CondJump;
        bool implicitFlags = operation is "cmp" or "cmn" or "tst" or "teq";
        string mnemonic = operation + (flags && !implicitFlags ? "s" : "") + ArmBranchDecoder.A32Condition((uint)cc) + width;
        return Make(operation, length, operands, cc, flags, writeBack, flow, mnemonic, text);
    }
}
